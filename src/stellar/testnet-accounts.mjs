import {
  Asset,
  BASE_FEE,
  Horizon,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
} from '@stellar/stellar-sdk';
import {
  DEFAULT_TESTNET_HORIZON_URL,
  DEFAULT_TESTNET_RPC_URL,
  STELLAR_TESTNET_CAIP2,
} from '@x402/stellar';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, '../..');
export const WALLETS_PATH = path.join(PROJECT_ROOT, '.testnet-wallets.json');
export const FRIENDBOT_URL = 'https://friendbot.stellar.org';

export function getNativeXlmSacAddress() {
  return Asset.native().contractId(Networks.TESTNET);
}

export function stellarExpertTxUrl(txHash) {
  return `https://stellar.expert/explorer/testnet/tx/${txHash}`;
}

export function stellarExpertAccountUrl(publicKey) {
  return `https://stellar.expert/explorer/testnet/account/${publicKey}`;
}

async function getXlmBalance(horizon, publicKey) {
  try {
    const account = await horizon.loadAccount(publicKey);
    const native = account.balances.find((b) => b.asset_type === 'native');
    return native ? Number.parseFloat(native.balance) : 0;
  } catch {
    return -1; // Account does not exist yet
  }
}

async function fundViaFriendbot(publicKey) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`Friendbot funding failed for ${publicKey} (${res.status}): ${body}`);
  }
  return res.json();
}

async function ensureFundedAccount(horizon, role, existingSecret) {
  const kp = existingSecret ? Keypair.fromSecret(existingSecret) : Keypair.random();
  const publicKey = kp.publicKey();
  const balance = await getXlmBalance(horizon, publicKey);

  if (balance < 10) {
    await fundViaFriendbot(publicKey);
  }

  const finalBalance = await getXlmBalance(horizon, publicKey);
  return {
    role,
    publicKey,
    secretKey: kp.secret(),
    xlmBalance: finalBalance,
  };
}

/**
 * Provision (or reuse cached) Stellar Testnet accounts for the Aegis-402 demo
 * and ensure each has Testnet XLM via Friendbot ($0 out-of-pocket).
 */
export async function ensureTestnetWallets({ walletsPath = WALLETS_PATH } = {}) {
  const horizon = new Horizon.Server(DEFAULT_TESTNET_HORIZON_URL);
  let cached = {};
  try {
    cached = JSON.parse(await fs.readFile(walletsPath, 'utf8'));
  } catch {
    cached = {};
  }

  const [agent, facilitator, merchant, rogueMerchant] = await Promise.all([
    ensureFundedAccount(horizon, 'agent', cached.agent?.secretKey),
    ensureFundedAccount(horizon, 'facilitator', cached.facilitator?.secretKey),
    ensureFundedAccount(horizon, 'merchant', cached.merchant?.secretKey),
    ensureFundedAccount(horizon, 'rogueMerchant', cached.rogueMerchant?.secretKey),
  ]);

  const result = {
    network: STELLAR_TESTNET_CAIP2,
    horizonUrl: DEFAULT_TESTNET_HORIZON_URL,
    rpcUrl: DEFAULT_TESTNET_RPC_URL,
    nativeXlmSac: getNativeXlmSacAddress(),
    agent,
    facilitator,
    merchant,
    rogueMerchant,
  };

  await fs.writeFile(
    walletsPath,
    JSON.stringify(
      {
        agent: { publicKey: agent.publicKey, secretKey: agent.secretKey },
        facilitator: { publicKey: facilitator.publicKey, secretKey: facilitator.secretKey },
        merchant: { publicKey: merchant.publicKey, secretKey: merchant.secretKey },
        rogueMerchant: { publicKey: rogueMerchant.publicKey, secretKey: rogueMerchant.secretKey },
      },
      null,
      2,
    ),
    'utf8',
  );

  return result;
}

/**
 * Anchor the private policy commitment (`policyRootHex`) onto the Agent's Stellar Testnet account
 * via `ManageData` so anyone can verify the anchored policy commitment onchain.
 */
export async function anchorPolicyRootOnTestnet({ secretKey, policyRootHex }) {
  const horizon = new Horizon.Server(DEFAULT_TESTNET_HORIZON_URL);
  const kp = Keypair.fromSecret(secretKey);
  const account = await horizon.loadAccount(kp.publicKey());

  const tx = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      Operation.manageData({
        name: 'zk_policy_root',
        value: Buffer.from(policyRootHex, 'hex'),
      }),
    )
    .setTimeout(60)
    .build();

  tx.sign(kp);
  const submit = await horizon.submitTransaction(tx);
  return {
    txHash: submit.hash,
    ledger: submit.ledger,
    explorerUrl: stellarExpertTxUrl(submit.hash),
  };
}
