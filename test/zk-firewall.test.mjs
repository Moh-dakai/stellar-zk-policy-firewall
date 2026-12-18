import test from 'node:test';
import assert from 'node:assert/strict';
import { Keypair } from '@stellar/stellar-sdk';
import {
  buildVendorAllowlistTree,
  createPrivatePolicy,
  decodePublicInputs,
  ZkPolicyEngine,
} from '../src/zk/policy-prover.mjs';
import { startFirewallServer } from '../src/x402/firewall-server.mjs';

let engine;
const vendorA = 'GAX5SNNVXFX7MCN2CLD2VTJFE42XFBIQKOCDAPOEIOWFGBOVSI6EJOSI';
const vendorB = 'GCEXAMPLEAPPROVEDVENDOR2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const rogueVendor = 'GB26POYRUXT4RBLBAT35Y3UAPY2HHTHQ2ZFJSEWT4CZDSOXGCV2NYJM6';

test.before(async () => {
  engine = await ZkPolicyEngine.create();
});

test.after(async () => {
  if (engine) {
    await engine.destroy();
  }
});

test('Vendor allowlist Merkle tree builds proofs only for approved members', () => {
  const tree = buildVendorAllowlistTree([vendorA, vendorB]);
  const proofA = tree.getProof(vendorA);
  const proofB = tree.getProof(vendorB);
  const proofRogue = tree.getProof(rogueVendor);

  assert.ok(proofA);
  assert.equal(proofA.index, 0);
  assert.equal(proofA.path.length, 3);
  assert.ok(proofB);
  assert.equal(proofB.index, 1);
  assert.equal(proofRogue, null);
});

test('Noir UltraHonk proves and verifies a compliant agent spend', async () => {
  const policy = createPrivatePolicy({
    vendors: [vendorA, vendorB],
    budgetCapStroops: 5_000_000n,
    perTxCapStroops: 2_000_000n,
  });

  const proofPkg = await engine.proveSpend({
    policy,
    vendorIdentifier: vendorB,
    spendAmountStroops: 1_500_000n,
    spentSoFarStroops: 1_000_000n,
    nonce: 7n,
  });

  const decoded = decodePublicInputs(proofPkg.publicInputs);
  assert.equal(decoded.policyRootHex, policy.policyRootHex);
  assert.equal(decoded.spendAmountStroops, 1_500_000n);
  assert.equal(decoded.nonce, 7n);

  const verified = await engine.verifySpendProof({
    proofPackage: proofPkg,
    expectedPolicyRootHex: policy.policyRootHex,
    expectedVendorIdentifier: vendorB,
    expectedSpendAmountStroops: 1_500_000n,
  });

  assert.equal(verified.valid, true);
  assert.ok(verified.proofBytes > 0);
});

test('Rejects unauthorized vendor, per-tx cap violation, and cumulative budget exhaustion', async () => {
  const policy = createPrivatePolicy({
    vendors: [vendorA],
    budgetCapStroops: 3_000_000n,
    perTxCapStroops: 2_000_000n,
  });

  await assert.rejects(
    () =>
      engine.proveSpend({
        policy,
        vendorIdentifier: rogueVendor,
        spendAmountStroops: 1_000_000n,
        spentSoFarStroops: 0n,
        nonce: 1n,
      }),
    /not in private allowlist/,
  );

  await assert.rejects(
    () =>
      engine.proveSpend({
        policy,
        vendorIdentifier: vendorA,
        spendAmountStroops: 2_500_000n,
        spentSoFarStroops: 0n,
        nonce: 2n,
      }),
    /per-tx spend cap/i,
  );

  await assert.rejects(
    () =>
      engine.proveSpend({
        policy,
        vendorIdentifier: vendorA,
        spendAmountStroops: 1_500_000n,
        spentSoFarStroops: 2_000_000n,
        nonce: 3n,
      }),
    /cumulative budget cap/i,
  );
});

test('Verifier rejects tampered public bindings and corrupted proof bytes', async () => {
  const policy = createPrivatePolicy({
    vendors: [vendorA, vendorB],
    budgetCapStroops: 5_000_000n,
    perTxCapStroops: 2_000_000n,
  });

  const proofPkg = await engine.proveSpend({
    policy,
    vendorIdentifier: vendorA,
    spendAmountStroops: 1_000_000n,
    spentSoFarStroops: 0n,
    nonce: 11n,
  });

  // Wrong vendor binding
  const wrongVendor = await engine.verifySpendProof({
    proofPackage: proofPkg,
    expectedPolicyRootHex: policy.policyRootHex,
    expectedVendorIdentifier: vendorB,
    expectedSpendAmountStroops: 1_000_000n,
  });
  assert.equal(wrongVendor.valid, false);
  assert.match(wrongVendor.reason, /vendor_commitment/);

  // Wrong invoice amount binding
  const wrongAmount = await engine.verifySpendProof({
    proofPackage: proofPkg,
    expectedPolicyRootHex: policy.policyRootHex,
    expectedVendorIdentifier: vendorA,
    expectedSpendAmountStroops: 999_999n,
  });
  assert.equal(wrongAmount.valid, false);
  assert.match(wrongAmount.reason, /spend amount/);

  // Corrupted proof bytes
  const bytes = Buffer.from(proofPkg.proofBase64, 'base64');
  bytes[100] ^= 0xff;
  const tamperedProof = {
    ...proofPkg,
    proofBase64: bytes.toString('base64'),
  };
  const corrupted = await engine.verifySpendProof({
    proofPackage: tamperedProof,
    expectedPolicyRootHex: policy.policyRootHex,
    expectedVendorIdentifier: vendorA,
    expectedSpendAmountStroops: 1_000_000n,
  });
  assert.equal(corrupted.valid, false);
});

test('Firewall HTTP server enforces 402 -> 403 on missing/tampered ZK proofs', async () => {
  const policy = createPrivatePolicy({
    vendors: [vendorA],
    budgetCapStroops: 5_000_000n,
    perTxCapStroops: 2_000_000n,
  });
  const facilitatorKp = Keypair.random();
  const agentKp = Keypair.random();

  const fw = await startFirewallServer({
    zkEngine: engine,
    anchoredPolicyRootHex: policy.policyRootHex,
    delegatedAgentAddress: agentKp.publicKey(),
    facilitatorSecretKey: facilitatorKp.secret(),
    merchantPublicKey: vendorA,
    priceStroops: '1000000',
  });

  try {
    // 1. Unpaid request returns HTTP 402 with PAYMENT-REQUIRED header
    const unpaid = await fetch(`${fw.baseUrl}/api/alpha-feed`);
    assert.equal(unpaid.status, 402);
    assert.ok(unpaid.headers.get('payment-required'));

    // 2. Payment signature without ZK proof returns HTTP 403
    const fakePayHeader = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString('base64');
    const missingZk = await fetch(`${fw.baseUrl}/api/alpha-feed`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': fakePayHeader,
      },
      body: JSON.stringify({}),
    });
    assert.equal(missingZk.status, 403);
    const missingBody = await missingZk.json();
    assert.equal(missingBody.firewall, 'BLOCKED');

    // 3. Proof generated for a different policy root is blocked with HTTP 403
    const otherPolicy = createPrivatePolicy({
      vendors: [vendorA],
      budgetCapStroops: 5_000_000n,
      perTxCapStroops: 2_000_000n,
    });
    const wrongRootProof = await engine.proveSpend({
      policy: otherPolicy,
      vendorIdentifier: vendorA,
      spendAmountStroops: 1_000_000n,
      spentSoFarStroops: 0n,
      nonce: 42n,
    });
    const wrongRootRes = await fetch(`${fw.baseUrl}/api/alpha-feed`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'PAYMENT-SIGNATURE': fakePayHeader,
      },
      body: JSON.stringify({ zkPolicyProof: wrongRootProof }),
    });
    assert.equal(wrongRootRes.status, 403);
    const wrongRootBody = await wrongRootRes.json();
    assert.match(wrongRootBody.reason, /policy_root/);
  } finally {
    await fw.close();
  }
});
