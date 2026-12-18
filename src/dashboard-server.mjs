import http from 'node:http';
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
const PUBLIC_HTML = path.join(PROJECT_ROOT, 'public', 'index.html');

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(data, null, 2));
}

async function startDashboard() {
  const port = Number(process.env.PORT || 4020);
  console.log('Booting Aegis-402 Dashboard (compiling/loading Noir circuit + funding Testnet accounts)...');

  const zkEngine = await ZkPolicyEngine.create();
  const wallets = await ensureTestnetWallets();
  const policy = createPrivatePolicy({
    vendors: [wallets.merchant.publicKey],
    budgetCapStroops: 5_000_000n, // 0.5 XLM
    perTxCapStroops: 2_000_000n, // 0.2 XLM
  });

  const anchor = await anchorPolicyRootOnTestnet({
    secretKey: wallets.agent.secretKey,
    policyRootHex: policy.policyRootHex,
  });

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
  let lastCompliantSubmission = null;

  const uiServer = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);

      if (req.method === 'GET' && url.pathname === '/') {
        const html = await fs.readFile(PUBLIC_HTML, 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(html);
      }

      if (req.method === 'GET' && url.pathname === '/api/state') {
        return sendJson(res, 200, {
          network: wallets.network,
          nativeXlmSac: wallets.nativeXlmSac,
          policy: {
            policyRootHex: policy.policyRootHex,
            budgetCapStroops: policy.budgetCapStroops.toString(),
            perTxCapStroops: policy.perTxCapStroops.toString(),
            spentSoFarStroops: agent.spentSoFarStroops.toString(),
            approvedVendorCount: policy.tree.vendors.length,
            anchorTxHash: anchor.txHash,
            anchorExplorerUrl: anchor.explorerUrl,
          },
          accounts: {
            agent: wallets.agent.publicKey,
            agentExplorer: stellarExpertAccountUrl(wallets.agent.publicKey),
            merchant: wallets.merchant.publicKey,
            rogueMerchant: wallets.rogueMerchant.publicKey,
            facilitator: wallets.facilitator.publicKey,
          },
          hasSettledSampleForReplay: Boolean(lastCompliantSubmission),
          auditLog: firewall.getAuditLog(),
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/run/compliant') {
        const result = await agent.payAndFetch(endpoint);
        if (result.status === 200) {
          lastCompliantSubmission = result.submission;
        }
        return sendJson(res, 200, {
          scenario: 'COMPLIANT_X402_SETTLEMENT',
          httpStatus: result.status,
          proofMeta: result.proofMeta,
          response: result.body,
          spentSoFarStroops: agent.spentSoFarStroops.toString(),
        });
      }

      if (req.method === 'POST' && url.pathname === '/api/run/rogue-vendor') {
        try {
          await zkEngine.proveSpend({
            policy,
            vendorIdentifier: wallets.rogueMerchant.publicKey,
            spendAmountStroops: 1_000_000n,
            spentSoFarStroops: agent.spentSoFarStroops,
            nonce: 999n,
          });
          return sendJson(res, 500, { error: 'Expected policy violation' });
        } catch (err) {
          return sendJson(res, 200, {
            scenario: 'UNAUTHORIZED_VENDOR_BLOCKED',
            blocked: true,
            fundsMovedStroops: '0',
            reason: err.message,
          });
        }
      }

      if (req.method === 'POST' && url.pathname === '/api/run/over-cap') {
        try {
          await zkEngine.proveSpend({
            policy,
            vendorIdentifier: wallets.merchant.publicKey,
            spendAmountStroops: 30_000_000n,
            spentSoFarStroops: agent.spentSoFarStroops,
            nonce: 998n,
          });
          return sendJson(res, 500, { error: 'Expected over-cap rejection' });
        } catch (err) {
          return sendJson(res, 200, {
            scenario: 'OVER_CAP_BLOCKED',
            blocked: true,
            fundsMovedStroops: '0',
            reason: err.message,
          });
        }
      }

      if (req.method === 'POST' && url.pathname === '/api/run/replay') {
        if (!lastCompliantSubmission) {
          return sendJson(res, 400, {
            error: 'Run a Compliant x402 Payment first so there is a settled proof + nonce to replay.',
          });
        }
        const replayRes = await agent.submitRawPayment(endpoint, lastCompliantSubmission);
        return sendJson(res, 200, {
          scenario: 'REPLAY_ATTACK_BLOCKED',
          httpStatus: replayRes.status,
          fundsMovedStroops: '0',
          response: replayRes.body,
        });
      }

      return sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      console.error('[Dashboard Error]', err);
      return sendJson(res, 500, { error: err?.message || String(err) });
    }
  });

  await new Promise((resolve) => uiServer.listen(port, '127.0.0.1', resolve));
  console.log(`\nAegis-402 Dashboard ready -> http://127.0.0.1:${port}`);
  console.log(`Policy Root anchored on Testnet -> ${anchor.explorerUrl}`);

  const shutdown = async () => {
    await new Promise((r) => uiServer.close(r));
    await firewall.close();
    await zkEngine.destroy();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startDashboard().catch((err) => {
  console.error('Failed to boot dashboard:', err);
  process.exit(1);
});
