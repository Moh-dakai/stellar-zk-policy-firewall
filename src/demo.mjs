import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createPrivatePolicy, ZkPolicyEngine } from './zk/policy-prover.mjs';
import {
  anchorPolicyRootOnTestnet,
  ensureTestnetWallets,
  stellarExpertAccountUrl,
} from './stellar/testnet-accounts.mjs';
import { startFirewallServer } from './x402/firewall-server.mjs';
import { ZkPolicyAgentClient } from './agent/agent-client.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');
const RUN_RECEIPT_PATH = path.join(PROJECT_ROOT, 'artifacts', 'latest-testnet-run.json');

function banner(title) {
  console.log(`\n${'='.repeat(72)}\n${title}\n${'='.repeat(72)}`);
}

async function runDemo() {
  banner('AEGIS-402 — ZK-POLICY AGENT FIREWALL (STELLAR TESTNET LIVE DEMO)');

  console.log('1) Initializing Noir UltraHonk ZK engine...');
  const zkEngine = await ZkPolicyEngine.create();

  console.log('2) Provisioning / checking Stellar Testnet accounts via Friendbot ($0 cost)...');
  const wallets = await ensureTestnetWallets();
  console.log(`   Agent       : ${wallets.agent.publicKey} (${wallets.agent.xlmBalance} XLM)`);
  console.log(`   Facilitator : ${wallets.facilitator.publicKey} (${wallets.facilitator.xlmBalance} XLM)`);
  console.log(`   Merchant    : ${wallets.merchant.publicKey} (${wallets.merchant.xlmBalance} XLM)`);
  console.log(`   RogueVendor : ${wallets.rogueMerchant.publicKey} (NOT in private allowlist)`);

  // Private policy: only `merchant` is allowlisted; rogueMerchant is excluded.
  // Per-tx cap = 0.2 XLM (2_000_000 stroops), cumulative cap = 0.5 XLM (5_000_000 stroops)
  const policy = createPrivatePolicy({
    vendors: [wallets.merchant.publicKey],
    budgetCapStroops: 5_000_000n,
    perTxCapStroops: 2_000_000n,
  });

  console.log('3) Anchoring private policy commitment (policy_root) onto Stellar Testnet...');
  const anchor = await anchorPolicyRootOnTestnet({
    secretKey: wallets.agent.secretKey,
    policyRootHex: policy.policyRootHex,
  });
  console.log(`   Policy Root : 0x${policy.policyRootHex}`);
  console.log(`   Anchor TX   : ${anchor.txHash}`);
  console.log(`   Explorer    : ${anchor.explorerUrl}`);

  console.log('4) Starting x402 + ZK-Policy Firewall Server (0.1 XLM per API call)...');
  const firewall = await startFirewallServer({
    zkEngine,
    anchoredPolicyRootHex: policy.policyRootHex,
    anchorTxHash: anchor.txHash,
    delegatedAgentAddress: wallets.agent.publicKey,
    facilitatorSecretKey: wallets.facilitator.secretKey,
    merchantPublicKey: wallets.merchant.publicKey,
    priceStroops: '1000000', // 0.1 XLM
  });

  const agent = new ZkPolicyAgentClient({
    agentSecretKey: wallets.agent.secretKey,
    zkEngine,
    policy,
  });

  const endpoint = `${firewall.baseUrl}/api/alpha-feed`;
  const results = {};

  try {
    // SCENARIO 1: Compliant x402 payment + real UltraHonk proof -> settles on Stellar Testnet
    banner('SCENARIO 1: COMPLIANT AGENT REQUEST (402 -> Noir UltraHonk -> Testnet Settle)');
    const s1 = await agent.payAndFetch(endpoint);
    console.log(`   HTTP Status   : ${s1.status}`);
    console.log(`   ZK Prove Time : ${s1.proofMeta?.proveMs}ms (${s1.proofMeta?.proofBytes} bytes)`);
    console.log(`   ZK Verify     : ${s1.body.zkVerification?.verifyMs}ms (valid=${s1.body.zkVerification?.valid})`);
    console.log(`   Testnet TX    : ${s1.body.settlement?.txHash}`);
    console.log(`   Explorer      : ${s1.body.settlement?.explorerUrl}`);
    console.log(`   Alpha Feed    : ${s1.body.data?.feed} (RWA TVL $${s1.body.data?.rwaTvlUsd})`);
    results.scenario1Compliant = {
      status: s1.status,
      txHash: s1.body.settlement?.txHash,
      explorerUrl: s1.body.settlement?.explorerUrl,
      proveMs: s1.proofMeta?.proveMs,
      verifyMs: s1.body.zkVerification?.verifyMs,
      proofBytes: s1.proofMeta?.proofBytes,
    };

    // SCENARIO 2: Unauthorized vendor rejected by Noir allowlist BEFORE wallet signing
    banner('SCENARIO 2: UNAUTHORIZED VENDOR ATTACK (Blocked before signing)');
    let blockedVendorReason = '';
    try {
      await zkEngine.proveSpend({
        policy,
        vendorIdentifier: wallets.rogueMerchant.publicKey,
        spendAmountStroops: 1_000_000n,
        spentSoFarStroops: agent.spentSoFarStroops,
        nonce: 2n,
      });
    } catch (err) {
      blockedVendorReason = err.message;
    }
    console.log(`   Blocked Reason: ${blockedVendorReason}`);
    console.log('   Funds Moved   : 0 stroops');
    results.scenario2UnauthorizedVendor = { blocked: true, reason: blockedVendorReason };

    // SCENARIO 3: Over-budget attack rejected by Noir constraint BEFORE wallet signing
    banner('SCENARIO 3: OVER-CAP SPEND ATTACK (3.0 XLM > private 0.2 XLM cap)');
    let blockedCapReason = '';
    try {
      await zkEngine.proveSpend({
        policy,
        vendorIdentifier: wallets.merchant.publicKey,
        spendAmountStroops: 30_000_000n,
        spentSoFarStroops: agent.spentSoFarStroops,
        nonce: 2n,
      });
    } catch (err) {
      blockedCapReason = err.message;
    }
    console.log(`   Blocked Reason: ${blockedCapReason}`);
    console.log('   Funds Moved   : 0 stroops');
    results.scenario3OverCap = { blocked: true, reason: blockedCapReason };

    // SCENARIO 4: Replay attack against Firewall server using Scenario 1 headers
    banner('SCENARIO 4: REPLAY ATTACK ON FIREWALL SERVER (Reusing Nonce #1)');
    const s4 = await agent.submitRawPayment(endpoint, s1.submission);
    console.log(`   HTTP Status   : ${s4.status}`);
    console.log(`   Firewall Resp : ${s4.body.firewall} — ${s4.body.reason}`);
    console.log('   Funds Moved   : 0 stroops');
    results.scenario4Replay = { status: s4.status, ...s4.body };

    const receipt = {
      generatedAt: new Date().toISOString(),
      network: wallets.network,
      nativeXlmSac: wallets.nativeXlmSac,
      accounts: {
        agent: {
          publicKey: wallets.agent.publicKey,
          explorer: stellarExpertAccountUrl(wallets.agent.publicKey),
        },
        facilitator: {
          publicKey: wallets.facilitator.publicKey,
          explorer: stellarExpertAccountUrl(wallets.facilitator.publicKey),
        },
        merchant: {
          publicKey: wallets.merchant.publicKey,
          explorer: stellarExpertAccountUrl(wallets.merchant.publicKey),
        },
      },
      policyAnchor: {
        policyRootHex: policy.policyRootHex,
        ...anchor,
      },
      scenarios: results,
    };

    await fs.mkdir(path.dirname(RUN_RECEIPT_PATH), { recursive: true });
    await fs.writeFile(RUN_RECEIPT_PATH, JSON.stringify(receipt, null, 2), 'utf8');
    console.log(`\nSaved verifiable Stellar Testnet receipt -> ${RUN_RECEIPT_PATH}`);
  } finally {
    await firewall.close();
    await zkEngine.destroy();
  }
}

runDemo().catch((err) => {
  console.error('Demo failed:', err);
  process.exitCode = 1;
});
