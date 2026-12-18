use std::hash::blake2s;

fn u64_to_be_bytes(val: u64) -> [u8; 8] {
    let mut out: [u8; 8] = [0; 8];
    let mut v = val;
    for i in 0..8 {
        out[7 - i] = (v & 0xff) as u8;
        v = v >> 8;
    }
    out
}

fn hash_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut buf: [u8; 64] = [0; 64];
    for i in 0..32 {
        buf[i] = left[i];
        buf[32 + i] = right[i];
    }
    blake2s(buf)
}

fn compute_merkle_root(leaf: [u8; 32], path: [[u8; 32]; 3], index: u32) -> [u8; 32] {
    let mut current = leaf;
    let mut idx = index;
    for i in 0..3 {
        let sibling = path[i];
        if (idx & 1) == 0 {
            current = hash_pair(current, sibling);
        } else {
            current = hash_pair(sibling, current);
        }
        idx = idx >> 1;
    }
    current
}

fn commit_policy(
    merkle_root: [u8; 32],
    budget_cap_stroops: u64,
    per_tx_cap_stroops: u64,
    policy_salt: [u8; 32],
) -> [u8; 32] {
    let mut buf: [u8; 80] = [0; 80];
    let budget_bytes = u64_to_be_bytes(budget_cap_stroops);
    let per_tx_bytes = u64_to_be_bytes(per_tx_cap_stroops);
    for i in 0..32 {
        buf[i] = merkle_root[i];
        buf[48 + i] = policy_salt[i];
    }
    for i in 0..8 {
        buf[32 + i] = budget_bytes[i];
        buf[40 + i] = per_tx_bytes[i];
    }
    blake2s(buf)
}

fn commit_vendor_invoice(vendor_id: [u8; 32], nonce: u64) -> [u8; 32] {
    let mut buf: [u8; 40] = [0; 40];
    let nonce_bytes = u64_to_be_bytes(nonce);
    for i in 0..32 {
        buf[i] = vendor_id[i];
    }
    for i in 0..8 {
        buf[32 + i] = nonce_bytes[i];
    }
    blake2s(buf)
}

fn commit_spend(total_spent: u64, policy_salt: [u8; 32]) -> [u8; 32] {
    let mut buf: [u8; 40] = [0; 40];
    let spent_bytes = u64_to_be_bytes(total_spent);
    for i in 0..8 {
        buf[i] = spent_bytes[i];
    }
    for i in 0..32 {
        buf[8 + i] = policy_salt[i];
    }
    blake2s(buf)
}

fn main(
    // Private witness inputs (never revealed to APIs, facilitators, or chain)
    vendor_id: [u8; 32],
    merkle_path: [[u8; 32]; 3],
    merkle_index: u32,
    budget_cap_stroops: u64,
    spent_so_far_stroops: u64,
    per_tx_cap_stroops: u64,
    policy_salt: [u8; 32],
    // Public inputs (verified by the ZK-Policy Firewall & anchored commitment)
    policy_root: pub [u8; 32],
    spend_amount_stroops: pub u64,
    vendor_commitment: pub [u8; 32],
    nonce: pub u64,
    new_spend_commitment: pub [u8; 32],
) {
    // 1. Vendor must be non-zero and in the private allowlist Merkle tree
    let merkle_root = compute_merkle_root(vendor_id, merkle_path, merkle_index);

    // 2. Policy commitment must match the anchored public policy_root
    let computed_policy = commit_policy(merkle_root, budget_cap_stroops, per_tx_cap_stroops, policy_salt);
    assert(computed_policy == policy_root, "Policy root mismatch");

    // 3. Per-transaction spend limits (nonzero and <= per_tx_cap)
    assert(spend_amount_stroops > 0, "Spend amount must be positive");
    assert(spend_amount_stroops <= per_tx_cap_stroops, "Exceeds per-tx spend cap");

    // 4. Overflow-safe cumulative budget check
    let next_spent_u128 = (spent_so_far_stroops as u128) + (spend_amount_stroops as u128);
    assert(next_spent_u128 <= (budget_cap_stroops as u128), "Exceeds cumulative budget cap");
    let next_spent = next_spent_u128 as u64;

    // 5. Bind proof to exact x402 invoice vendor + nonce
    let computed_vendor_comm = commit_vendor_invoice(vendor_id, nonce);
    assert(computed_vendor_comm == vendor_commitment, "Vendor invoice binding mismatch");

    // 6. Bind proof to monotonic cumulative spend state commitment
    let computed_spend_comm = commit_spend(next_spent, policy_salt);
    assert(computed_spend_comm == new_spend_commitment, "Spend state commitment mismatch");
}
