import http from 'node:http';
import {
  STELLAR_TESTNET_CAIP2,
  createEd25519Signer,
  DEFAULT_TESTNET_HORIZON_URL,
  DEFAULT_TESTNET_RPC_URL,
} from '@x402/stellar';
import { ExactStellarScheme as ExactStellarFacilitatorScheme } from '@x402/stellar/exact/facilitator';
import { getNativeXlmSacAddress, stellarExpertTxUrl } from '../stellar/testnet-accounts.mjs';

function sendJson(res, statusCode, body, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body, null, 2));
}

function decodeBase64Json(headerVal) {
  const raw = Buffer.from(headerVal, 'base64').toString('utf8');
  return JSON.parse(raw);
}

function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (chunks.length === 0) return resolve(null);
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

/**
 * Start an HTTP resource server protected by both:
 * 1) x402 (`@x402/stellar` ExactStellarScheme + live Stellar Testnet settlement)
 * 2) Aegis ZK-Policy Firewall (Noir UltraHonk proof + delegated signer + anti-replay nonce)
 */
export async function startFirewallServer({
  port = 0,
  host = '127.0.0.1',
  zkEngine,
  anchoredPolicyRootHex,
  anchorTxHash = null,
  delegatedAgentAddress,
  facilitatorSecretKey,
  merchantPublicKey,
  priceStroops = '1000000', // 0.1 XLM on Testnet
  sessionExpiresAtMs = Date.now() + 24 * 60 * 60 * 1000,
}) {
  const facilitatorSigner = createEd25519Signer(facilitatorSecretKey, STELLAR_TESTNET_CAIP2);
  const facilitator = new ExactStellarFacilitatorScheme([facilitatorSigner], {
    rpcConfig: {
      url: DEFAULT_TESTNET_RPC_URL,
      horizonUrl: DEFAULT_TESTNET_HORIZON_URL,
    },
    maxTransactionFeeStroops: 250_000,
    inclusionFeeStroops: 200,
  });

  const usedNonces = new Set();
  const auditLog = [];

  const paymentRequirements = {
    scheme: 'exact',
    network: STELLAR_TESTNET_CAIP2,
    asset: getNativeXlmSacAddress(),
    amount: String(priceStroops),
    payTo: merchantPublicKey,
    maxTimeoutSeconds: 120,
    extra: {
      areFeesSponsored: true,
    },
  };

  const server = http.createServer({ maxHeaderSize: 131072 }, async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);

    if (req.method === 'GET' && url.pathname === '/health') {
      return sendJson(res, 200, { ok: true, network: STELLAR_TESTNET_CAIP2 });
    }

    if (req.method === 'GET' && url.pathname === '/api/policy-status') {
      return sendJson(res, 200, {
        network: STELLAR_TESTNET_CAIP2,
        anchoredPolicyRootHex,
        anchorTxHash,
        anchorExplorerUrl: anchorTxHash ? stellarExpertTxUrl(anchorTxHash) : null,
        delegatedAgentAddress,
        merchantPayTo: merchantPublicKey,
        assetSac: paymentRequirements.asset,
        priceStroops: paymentRequirements.amount,
        usedNonceCount: usedNonces.size,
        auditLog,
      });
    }

    if ((req.method === 'GET' || req.method === 'POST') && url.pathname === '/api/alpha-feed') {
      const paymentSigHeader = req.headers['payment-signature'];
      const zkHeader = req.headers['x-zk-policy-proof'];
      const bodyJson = req.method === 'POST' ? await readJsonBody(req) : null;

      if (!paymentSigHeader) {
        const paymentRequired = {
          x402Version: 2,
          resource: {
            url: `${url.origin}/api/alpha-feed`,
            description: 'Stellar 2026 Market & Oracle Alpha Feed (x402 + ZK-Policy Protected)',
            mimeType: 'application/json',
          },
          accepts: [paymentRequirements],
          zkPolicyFirewall: {
            requiredProof: 'POST body { zkPolicyProof } or X-ZK-Policy-Proof header',
            policyRootHex: anchoredPolicyRootHex,
            vendorIdentifier: merchantPublicKey,
          },
        };

        return sendJson(
          res,
          402,
          {
            error: 'Payment Required',
            ...paymentRequired,
          },
          {
            'PAYMENT-REQUIRED': encodeBase64Json(paymentRequired),
          },
        );
      }

      // 1. Require ZK Policy Proof (body.zkPolicyProof or X-ZK-Policy-Proof header) alongside x402 payment signature
      const hasBodyProof = bodyJson && bodyJson.zkPolicyProof;
      if (!hasBodyProof && (!zkHeader || typeof zkHeader !== 'string')) {
        const entry = {
          timestamp: new Date().toISOString(),
          outcome: 'BLOCKED',
          reason: 'Missing ZK policy proof (zkPolicyProof body or X-ZK-Policy-Proof header)',
        };
        auditLog.push(entry);
        return sendJson(res, 403, { firewall: 'BLOCKED', reason: entry.reason });
      }

      let proofPackage;
      let paymentPayload;
      try {
        proofPackage = hasBodyProof ? bodyJson.zkPolicyProof : decodeBase64Json(zkHeader);
        paymentPayload = decodeBase64Json(String(paymentSigHeader));
      } catch (err) {
        return sendJson(res, 400, { firewall: 'INVALID_HEADER', reason: err.message });
      }

      // 2. Smart Account Delegation & Session Window Check
      if (Date.now() > sessionExpiresAtMs) {
        const entry = {
          timestamp: new Date().toISOString(),
          outcome: 'BLOCKED',
          reason: 'Smart Account agent session expired',
        };
        auditLog.push(entry);
        return sendJson(res, 403, { firewall: 'BLOCKED', reason: entry.reason });
      }

      // 3. Anti-replay nonce check BEFORE running Barretenberg verification or Soroban RPC
      const claimedNonce = proofPackage?.publicClaims?.nonce;
      if (!claimedNonce || usedNonces.has(String(claimedNonce))) {
        const entry = {
          timestamp: new Date().toISOString(),
          outcome: 'BLOCKED',
          reason: `Replay blocked: nonce "${claimedNonce}" already spent or missing`,
        };
        auditLog.push(entry);
        return sendJson(res, 403, { firewall: 'BLOCKED', reason: entry.reason });
      }

      // 4. Cryptographic UltraHonk ZK Proof + Public-Input Binding Verification
      const zkResult = await zkEngine.verifySpendProof({
        proofPackage,
        expectedPolicyRootHex: anchoredPolicyRootHex,
        expectedVendorIdentifier: merchantPublicKey,
        expectedSpendAmountStroops: paymentRequirements.amount,
      });

      if (!zkResult.valid) {
        const entry = {
          timestamp: new Date().toISOString(),
          outcome: 'BLOCKED',
          reason: zkResult.reason,
        };
        auditLog.push(entry);
        return sendJson(res, 403, { firewall: 'BLOCKED', reason: zkResult.reason });
      }

      // Double-check decoded ZK nonce matches claimed nonce
      if (usedNonces.has(zkResult.decoded.nonce)) {
        const reason = `Replay blocked: decoded nonce "${zkResult.decoded.nonce}" already spent`;
        auditLog.push({ timestamp: new Date().toISOString(), outcome: 'BLOCKED', reason });
        return sendJson(res, 403, { firewall: 'BLOCKED', reason });
      }

      // 5. Verify & Settle via @x402/stellar Facilitator on Stellar Testnet
      const fullPayload = {
        x402Version: 2,
        accepted: paymentRequirements,
        payload: paymentPayload.payload ?? paymentPayload,
      };

      const verifyRes = await facilitator.verify(fullPayload, paymentRequirements);
      if (!verifyRes.isValid) {
        const reason = `x402 Stellar verification failed: ${verifyRes.invalidReason || 'unknown'}`;
        auditLog.push({ timestamp: new Date().toISOString(), outcome: 'BLOCKED', reason });
        return sendJson(res, 402, { firewall: 'X402_INVALID', reason, details: verifyRes });
      }

      if (delegatedAgentAddress && verifyRes.payer && verifyRes.payer !== delegatedAgentAddress) {
        const reason = `Unauthorized payer ${verifyRes.payer}; expected delegated agent ${delegatedAgentAddress}`;
        auditLog.push({ timestamp: new Date().toISOString(), outcome: 'BLOCKED', reason });
        return sendJson(res, 403, { firewall: 'BLOCKED', reason });
      }

      const settleRes = await facilitator.settle(fullPayload, paymentRequirements);
      if (!settleRes.success) {
        const reason = `x402 settlement failed: ${settleRes.errorReason || settleRes.errorMessage}`;
        auditLog.push({ timestamp: new Date().toISOString(), outcome: 'SETTLEMENT_FAILED', reason });
        return sendJson(res, 502, { firewall: 'SETTLEMENT_FAILED', reason, details: settleRes });
      }

      usedNonces.add(zkResult.decoded.nonce);
      const record = {
        timestamp: new Date().toISOString(),
        outcome: 'SETTLED',
        nonce: zkResult.decoded.nonce,
        payer: settleRes.payer || delegatedAgentAddress,
        payTo: merchantPublicKey,
        amountStroops: paymentRequirements.amount,
        verifyMs: zkResult.verifyMs,
        proofBytes: zkResult.proofBytes,
        newSpendCommitmentHex: zkResult.decoded.newSpendCommitmentHex,
        txHash: settleRes.transaction,
        explorerUrl: stellarExpertTxUrl(settleRes.transaction),
      };
      auditLog.push(record);

      return sendJson(
        res,
        200,
        {
          status: 'PAID_AND_VERIFIED',
          firewall: 'ALLOWED',
          zkVerification: {
            valid: true,
            verifyMs: zkResult.verifyMs,
            proofBytes: zkResult.proofBytes,
            policyRootHex: zkResult.decoded.policyRootHex,
            newSpendCommitmentHex: zkResult.decoded.newSpendCommitmentHex,
            nonce: zkResult.decoded.nonce,
          },
          settlement: {
            network: STELLAR_TESTNET_CAIP2,
            txHash: settleRes.transaction,
            explorerUrl: stellarExpertTxUrl(settleRes.transaction),
            amountStroops: paymentRequirements.amount,
            assetSac: paymentRequirements.asset,
          },
          data: {
            feed: 'Stellar 2026 Full Orbit Market Pulse',
            rwaTvlUsd: '5,120,000,000',
            oracles: ['Reflector', 'Pyth', 'RedStone', 'Chainlink'],
            rails: ['x402', 'CCTP', 'LayerZero', 'Axelar'],
            generatedAt: new Date().toISOString(),
          },
        },
        {
          'PAYMENT-RESPONSE': encodeBase64Json(settleRes),
        },
      );
    }

    return sendJson(res, 404, { error: 'Not Found' });
    } catch (err) {
      console.error('[Firewall Server Error]', err);
      if (!res.headersSent) {
        return sendJson(res, 500, { firewall: 'ERROR', reason: err?.message || String(err) });
      }
      res.end();
    }
  });

  await new Promise((resolve) => server.listen(port, host, resolve));
  const address = server.address();
  const baseUrl = `http://${host}:${address.port}`;

  return {
    server,
    baseUrl,
    paymentRequirements,
    getAuditLog: () => [...auditLog],
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}
