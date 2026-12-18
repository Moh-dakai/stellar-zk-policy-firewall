import {
  STELLAR_TESTNET_CAIP2,
  createEd25519Signer,
  DEFAULT_TESTNET_HORIZON_URL,
  DEFAULT_TESTNET_RPC_URL,
} from '@x402/stellar';
import { ExactStellarScheme as ExactStellarClientScheme } from '@x402/stellar/exact/client';

function encodeBase64Json(obj) {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
}

function decodeBase64Json(val) {
  return JSON.parse(Buffer.from(val, 'base64').toString('utf8'));
}

/**
 * Autonomous AI agent client that enforces a local private Noir policy
 * BEFORE signing any x402 Soroban `transfer()` authorization entry.
 */
export class ZkPolicyAgentClient {
  #signer;
  #x402Client;
  #zkEngine;
  #policy;
  #spentSoFarStroops = 0n;
  #nonceCounter = 0n;

  constructor({ agentSecretKey, zkEngine, policy }) {
    this.#signer = createEd25519Signer(agentSecretKey, STELLAR_TESTNET_CAIP2);
    this.#x402Client = new ExactStellarClientScheme(this.#signer, {
      url: DEFAULT_TESTNET_RPC_URL,
      horizonUrl: DEFAULT_TESTNET_HORIZON_URL,
    });
    this.#zkEngine = zkEngine;
    this.#policy = policy;
  }

  get address() {
    return this.#signer.address;
  }

  get spentSoFarStroops() {
    return this.#spentSoFarStroops;
  }

  /**
   * Fetch a 402-protected resource:
   * 1. Request resource -> receive HTTP 402 + PAYMENT-REQUIRED
   * 2. Prove policy compliance in Noir UltraHonk BEFORE signing any funds
   * 3. Sign x402 Soroban auth entry (`ExactStellarScheme`)
   * 4. Submit PAYMENT-SIGNATURE + X-ZK-Policy-Proof and return full result
   */
  async payAndFetch(resourceUrl, { overrideSpendStroops = null } = {}) {
    const initialRes = await fetch(resourceUrl);
    if (initialRes.status !== 402) {
      return {
        status: initialRes.status,
        body: await initialRes.json(),
      };
    }

    const reqHeader = initialRes.headers.get('payment-required');
    const paymentRequired = reqHeader
      ? decodeBase64Json(reqHeader)
      : await initialRes.json();

    const requirements = paymentRequired.accepts[0];
    const vendorIdentifier = requirements.payTo;
    const invoiceAmount = BigInt(overrideSpendStroops ?? requirements.amount);
    const nextNonce = this.#nonceCounter + 1n;

    // Step 2: Generate ZK proof BEFORE touching wallet signer
    const proofPackage = await this.#zkEngine.proveSpend({
      policy: this.#policy,
      vendorIdentifier,
      spendAmountStroops: invoiceAmount,
      spentSoFarStroops: this.#spentSoFarStroops,
      nonce: nextNonce,
    });

    // Step 3: Sign x402 Soroban transfer() auth entry
    const paymentPayload = await this.#x402Client.createPaymentPayload(2, requirements);

    const paymentHeaderB64 = encodeBase64Json(paymentPayload);

    // Step 4: Submit paid request through ZK-Policy Firewall (x402 signature in header, UltraHonk proof in JSON body)
    const paidRes = await fetch(resourceUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': paymentHeaderB64,
      },
      body: JSON.stringify({ zkPolicyProof: proofPackage }),
    });

    const rawText = await paidRes.text();
    let body;
    try {
      body = rawText ? JSON.parse(rawText) : { emptyBody: true };
    } catch {
      body = { rawText };
    }
    if (paidRes.ok) {
      this.#nonceCounter = nextNonce;
      this.#spentSoFarStroops += invoiceAmount;
    }

    return {
      status: paidRes.status,
      body,
      submission: {
        paymentHeaderB64,
        proofPackage,
      },
      proofMeta: proofPackage.meta,
    };
  }

  /**
   * Replay or submit an explicit payment header + proof package against the Firewall server.
   */
  async submitRawPayment(resourceUrl, { paymentHeaderB64, proofPackage }) {
    const res = await fetch(resourceUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': paymentHeaderB64,
      },
      body: JSON.stringify({ zkPolicyProof: proofPackage }),
    });
    const rawText = await res.text();
    let body;
    try {
      body = rawText ? JSON.parse(rawText) : { emptyBody: true };
    } catch {
      body = { rawText };
    }
    return {
      status: res.status,
      body,
    };
  }
}
