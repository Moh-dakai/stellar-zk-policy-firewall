import { Noir, blake2s256 } from '@noir-lang/noir_js';
import { Barretenberg, UltraHonkBackend } from '@aztec/bb.js';
import crypto from 'node:crypto';
import { compileAgentPolicyCircuit } from './compile-circuit.mjs';

export const TREE_DEPTH = 3;
export const MAX_VENDORS = 2 ** TREE_DEPTH;

export function u64ToBeBytes(val) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(val), false);
  return buf;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, arr) => sum + arr.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

export function hexToBytes(hex) {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  return new Uint8Array(Buffer.from(clean, 'hex'));
}

export function hashVendorId(vendorIdentifier) {
  return blake2s256(Buffer.from(String(vendorIdentifier), 'utf8'));
}

function hashPair(left, right) {
  return blake2s256(concatBytes(left, right));
}

/**
 * Build a depth-3 BLAKE2s Merkle allowlist tree (capacity 8 private vendors).
 */
export function buildVendorAllowlistTree(vendorIdentifiers) {
  if (!Array.isArray(vendorIdentifiers) || vendorIdentifiers.length === 0) {
    throw new Error('At least one approved vendor is required.');
  }
  if (vendorIdentifiers.length > MAX_VENDORS) {
    throw new Error(`Depth-${TREE_DEPTH} allowlist supports at most ${MAX_VENDORS} vendors.`);
  }

  const zeroLeaf = new Uint8Array(32);
  const leaves = Array.from({ length: MAX_VENDORS }, (_, idx) =>
    idx < vendorIdentifiers.length ? hashVendorId(vendorIdentifiers[idx]) : zeroLeaf,
  );

  const levels = [leaves];
  let current = leaves;
  for (let d = 0; d < TREE_DEPTH; d += 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      next.push(hashPair(current[i], current[i + 1]));
    }
    levels.push(next);
    current = next;
  }

  const merkleRoot = levels[TREE_DEPTH][0];

  return {
    merkleRoot,
    merkleRootHex: bytesToHex(merkleRoot),
    vendors: [...vendorIdentifiers],
    getProof(vendorIdentifier) {
      const idx = vendorIdentifiers.indexOf(vendorIdentifier);
      if (idx === -1) {
        return null;
      }
      const path = [];
      let cursor = idx;
      for (let d = 0; d < TREE_DEPTH; d += 1) {
        const siblingIdx = cursor ^ 1;
        path.push(levels[d][siblingIdx]);
        cursor >>= 1;
      }
      return {
        index: idx,
        leaf: leaves[idx],
        path,
      };
    },
  };
}

export function computePolicyRoot(merkleRoot, budgetCapStroops, perTxCapStroops, policySalt) {
  return blake2s256(
    concatBytes(merkleRoot, u64ToBeBytes(budgetCapStroops), u64ToBeBytes(perTxCapStroops), policySalt),
  );
}

export function computeVendorCommitment(vendorIdBytes, nonce) {
  return blake2s256(concatBytes(vendorIdBytes, u64ToBeBytes(nonce)));
}

export function computeSpendCommitment(totalSpentStroops, policySalt) {
  return blake2s256(concatBytes(u64ToBeBytes(totalSpentStroops), policySalt));
}

/**
 * Create a private agent spending policy with its public cryptographic commitment (`policyRoot`).
 */
export function createPrivatePolicy({
  vendors,
  budgetCapStroops,
  perTxCapStroops,
  saltBytes = crypto.randomBytes(32),
}) {
  const tree = buildVendorAllowlistTree(vendors);
  const budgetCap = BigInt(budgetCapStroops);
  const perTxCap = BigInt(perTxCapStroops);
  const policyRoot = computePolicyRoot(tree.merkleRoot, budgetCap, perTxCap, saltBytes);

  return {
    tree,
    budgetCapStroops: budgetCap,
    perTxCapStroops: perTxCap,
    policySalt: new Uint8Array(saltBytes),
    policyRoot,
    policyRootHex: bytesToHex(policyRoot),
  };
}

/**
 * Decode UltraHonk public input field elements matching Noir's ABI order:
 * - policy_root: [u8; 32] -> 32 field elements
 * - spend_amount_stroops: u64 -> 1 field element
 * - vendor_commitment: [u8; 32] -> 32 field elements
 * - nonce: u64 -> 1 field element
 * - new_spend_commitment: [u8; 32] -> 32 field elements
 * Total: 98 public field elements.
 */
export function decodePublicInputs(publicInputs) {
  if (!Array.isArray(publicInputs) || publicInputs.length !== 98) {
    throw new Error(`Expected 98 public input fields, got ${publicInputs?.length}`);
  }

  const readBytes32 = (start) => {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      out[i] = Number(BigInt(publicInputs[start + i]) & 0xffn);
    }
    return out;
  };

  return {
    policyRoot: readBytes32(0),
    policyRootHex: bytesToHex(readBytes32(0)),
    spendAmountStroops: BigInt(publicInputs[32]),
    vendorCommitment: readBytes32(33),
    vendorCommitmentHex: bytesToHex(readBytes32(33)),
    nonce: BigInt(publicInputs[65]),
    newSpendCommitment: readBytes32(66),
    newSpendCommitmentHex: bytesToHex(readBytes32(66)),
  };
}

/**
 * Stateful Noir + Barretenberg UltraHonk engine for proving & verifying agent spend policies.
 */
export class ZkPolicyEngine {
  #program;
  #noir;
  #api;
  #backend;

  constructor(program, noir, api, backend) {
    this.#program = program;
    this.#noir = noir;
    this.#api = api;
    this.#backend = backend;
  }

  static async create() {
    const program = await compileAgentPolicyCircuit();
    const noir = new Noir(program);
    const api = await Barretenberg.new();
    const backend = new UltraHonkBackend(program.bytecode, api);
    return new ZkPolicyEngine(program, noir, api, backend);
  }

  async destroy() {
    await this.#api.destroy();
  }

  /**
   * Generate a real UltraHonk ZK proof for an agent payment request.
   * Throws if the spend violates any private policy constraint (unauthorized vendor,
   * over per-tx cap, or over cumulative budget cap).
   */
  async proveSpend({ policy, vendorIdentifier, spendAmountStroops, spentSoFarStroops, nonce }) {
    const spend = BigInt(spendAmountStroops);
    const spentSoFar = BigInt(spentSoFarStroops);
    const nonceBig = BigInt(nonce);

    const merkleProof = policy.tree.getProof(vendorIdentifier);
    if (!merkleProof) {
      throw new Error(`Policy violation: vendor "${vendorIdentifier}" is not in private allowlist`);
    }

    const vendorCommitment = computeVendorCommitment(merkleProof.leaf, nonceBig);
    const newSpendCommitment = computeSpendCommitment(spentSoFar + spend, policy.policySalt);

    const start = Date.now();
    const { witness } = await this.#noir.execute({
      vendor_id: Array.from(merkleProof.leaf),
      merkle_path: merkleProof.path.map((node) => Array.from(node)),
      merkle_index: merkleProof.index,
      budget_cap_stroops: policy.budgetCapStroops.toString(),
      spent_so_far_stroops: spentSoFar.toString(),
      per_tx_cap_stroops: policy.perTxCapStroops.toString(),
      policy_salt: Array.from(policy.policySalt),
      policy_root: Array.from(policy.policyRoot),
      spend_amount_stroops: spend.toString(),
      vendor_commitment: Array.from(vendorCommitment),
      nonce: nonceBig.toString(),
      new_spend_commitment: Array.from(newSpendCommitment),
    });

    const proofData = await this.#backend.generateProof(witness);
    const proveMs = Date.now() - start;

    return {
      proofBase64: Buffer.from(proofData.proof).toString('base64'),
      publicInputs: proofData.publicInputs,
      publicClaims: {
        policyRootHex: policy.policyRootHex,
        spendAmountStroops: spend.toString(),
        vendorCommitmentHex: bytesToHex(vendorCommitment),
        nonce: nonceBig.toString(),
        newSpendCommitmentHex: bytesToHex(newSpendCommitment),
      },
      meta: {
        proveMs,
        proofBytes: proofData.proof.length,
        bytecodeChars: this.#program.bytecode.length,
      },
    };
  }

  /**
   * Verify an UltraHonk ZK proof and bind its public inputs to the expected policy & x402 payment.
   */
  async verifySpendProof({
    proofPackage,
    expectedPolicyRootHex,
    expectedVendorIdentifier,
    expectedSpendAmountStroops,
  }) {
    if (!proofPackage?.proofBase64 || !Array.isArray(proofPackage?.publicInputs)) {
      return { valid: false, reason: 'Malformed ZK proof package' };
    }

    let decoded;
    try {
      decoded = decodePublicInputs(proofPackage.publicInputs);
    } catch (err) {
      return { valid: false, reason: err.message };
    }

    if (decoded.policyRootHex !== expectedPolicyRootHex) {
      return { valid: false, reason: 'Proof policy_root does not match anchored Smart Account policy' };
    }

    if (decoded.spendAmountStroops !== BigInt(expectedSpendAmountStroops)) {
      return {
        valid: false,
        reason: `Proof spend amount (${decoded.spendAmountStroops}) != x402 invoice (${expectedSpendAmountStroops})`,
      };
    }

    const expectedVendorComm = bytesToHex(
      computeVendorCommitment(hashVendorId(expectedVendorIdentifier), decoded.nonce),
    );
    if (decoded.vendorCommitmentHex !== expectedVendorComm) {
      return { valid: false, reason: 'Proof vendor_commitment does not bind to target vendor + nonce' };
    }

    const start = Date.now();
    const proofBytes = new Uint8Array(Buffer.from(proofPackage.proofBase64, 'base64'));
    const verified = await this.#backend.verifyProof({
      proof: proofBytes,
      publicInputs: proofPackage.publicInputs,
    });
    const verifyMs = Date.now() - start;

    if (!verified) {
      return { valid: false, reason: 'UltraHonk cryptographic proof verification failed' };
    }

    return {
      valid: true,
      verifyMs,
      proofBytes: proofBytes.length,
      decoded: {
        policyRootHex: decoded.policyRootHex,
        spendAmountStroops: decoded.spendAmountStroops.toString(),
        vendorCommitmentHex: decoded.vendorCommitmentHex,
        nonce: decoded.nonce.toString(),
        newSpendCommitmentHex: decoded.newSpendCommitmentHex,
      },
    };
  }
}
