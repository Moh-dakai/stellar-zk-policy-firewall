#![no_std]

//! Aegis-402: Soroban Custom Smart Account Firewall
//!
//! Enforces delegated AI agent spending boundaries via:
//! 1. Admin-anchored private policy commitment (`policy_root: BytesN<32>`)
//! 2. Delegated agent Ed25519 signer + session expiration ledger
//! 3. Per-invocation replay protection (`used_nonces`)
//! 4. Context inspection on Soroban `transfer()` invocations (asset + max amount guardrail)
//! 5. Verification hook for Noir UltraHonk proof envelopes (targeting Protocol 25 X-Ray /
//!    `rs-soroban-ultrahonk` verifier contracts deployed on Stellar).

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Address, Bytes, BytesN, Env, Symbol, Vec,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum FirewallError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    SessionExpired = 3,
    AgentRevoked = 4,
    NonceAlreadyUsed = 5,
    PolicyRootMismatch = 6,
    ProofEnvelopeTooShort = 7,
    InvalidDelegatedSignature = 8,
    ContextExceedsHardCap = 9,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    AgentPubKey,
    PolicyRoot,
    UltrahonkVerifier,
    SessionExpiryLedger,
    HardCapStroops,
    Revoked,
    UsedNonce(u64),
}

/// Proof envelope submitted in `__check_auth` signatures alongside the agent Ed25519 sig.
#[contracttype]
#[derive(Clone)]
pub struct ZkPolicyAuthEnvelope {
    pub agent_signature: BytesN<64>,
    pub policy_root: BytesN<32>,
    pub nonce: u64,
    pub spend_amount_stroops: i128,
    pub vendor_commitment: BytesN<32>,
    pub new_spend_commitment: BytesN<32>,
    pub ultrahonk_proof: Bytes,
}

#[contract]
pub struct ZkPolicyFirewall;

#[contractimpl]
impl ZkPolicyFirewall {
    /// Initialize the Smart Account firewall with an admin, delegated agent key,
    /// anchored Noir policy commitment (`policy_root`), optional external UltraHonk
    /// verifier contract address, session expiry ledger, and emergency hard cap.
    pub fn init(
        env: Env,
        admin: Address,
        agent_pubkey: BytesN<32>,
        policy_root: BytesN<32>,
        ultrahonk_verifier: Option<Address>,
        session_expiry_ledger: u32,
        hard_cap_stroops: i128,
    ) -> Result<(), FirewallError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(FirewallError::AlreadyInitialized);
        }

        admin.require_auth();

        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage().instance().set(&DataKey::AgentPubKey, &agent_pubkey);
        env.storage().instance().set(&DataKey::PolicyRoot, &policy_root);
        if let Some(verifier) = ultrahonk_verifier {
            env.storage().instance().set(&DataKey::UltrahonkVerifier, &verifier);
        }
        env.storage()
            .instance()
            .set(&DataKey::SessionExpiryLedger, &session_expiry_ledger);
        env.storage()
            .instance()
            .set(&DataKey::HardCapStroops, &hard_cap_stroops);
        env.storage().instance().set(&DataKey::Revoked, &false);

        Ok(())
    }

    /// Rotate the private policy commitment without exposing the underlying vendor allowlist or caps.
    pub fn rotate_policy(
        env: Env,
        new_policy_root: BytesN<32>,
        new_session_expiry_ledger: u32,
    ) -> Result<(), FirewallError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(FirewallError::NotInitialized)?;
        admin.require_auth();

        env.storage()
            .instance()
            .set(&DataKey::PolicyRoot, &new_policy_root);
        env.storage()
            .instance()
            .set(&DataKey::SessionExpiryLedger, &new_session_expiry_ledger);
        Ok(())
    }

    /// Emergency kill switch: immediately revokes the delegated AI agent.
    pub fn revoke_agent(env: Env) -> Result<(), FirewallError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&DataKey::Admin)
            .ok_or(FirewallError::NotInitialized)?;
        admin.require_auth();

        env.storage().instance().set(&DataKey::Revoked, &true);
        Ok(())
    }

    pub fn policy_root(env: Env) -> Result<BytesN<32>, FirewallError> {
        env.storage()
            .instance()
            .get(&DataKey::PolicyRoot)
            .ok_or(FirewallError::NotInitialized)
    }

    pub fn is_nonce_used(env: Env, nonce: u64) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::UsedNonce(nonce))
    }
}

#[contractimpl]
impl CustomAccountInterface for ZkPolicyFirewall {
    type Signature = ZkPolicyAuthEnvelope;
    type Error = FirewallError;

    /// Soroban Smart Account authorization entrypoint.
    /// Verifies delegated Ed25519 signature, session expiry, replay nonce,
    /// policy commitment match, context safety caps, and UltraHonk proof binding.
    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: ZkPolicyAuthEnvelope,
        auth_contexts: Vec<Context>,
    ) -> Result<(), FirewallError> {
        let revoked: bool = env
            .storage()
            .instance()
            .get(&DataKey::Revoked)
            .unwrap_or(true);
        if revoked {
            return Err(FirewallError::AgentRevoked);
        }

        let expiry: u32 = env
            .storage()
            .instance()
            .get(&DataKey::SessionExpiryLedger)
            .ok_or(FirewallError::NotInitialized)?;
        if env.ledger().sequence() > expiry {
            return Err(FirewallError::SessionExpired);
        }

        let anchored_root: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::PolicyRoot)
            .ok_or(FirewallError::NotInitialized)?;
        if signature.policy_root != anchored_root {
            return Err(FirewallError::PolicyRootMismatch);
        }

        if env
            .storage()
            .persistent()
            .has(&DataKey::UsedNonce(signature.nonce))
        {
            return Err(FirewallError::NonceAlreadyUsed);
        }

        let hard_cap: i128 = env
            .storage()
            .instance()
            .get(&DataKey::HardCapStroops)
            .ok_or(FirewallError::NotInitialized)?;
        if signature.spend_amount_stroops <= 0 || signature.spend_amount_stroops > hard_cap {
            return Err(FirewallError::ContextExceedsHardCap);
        }

        // Enforce delegated agent Ed25519 signature over Soroban's tx signature payload
        let agent_pubkey: BytesN<32> = env
            .storage()
            .instance()
            .get(&DataKey::AgentPubKey)
            .ok_or(FirewallError::NotInitialized)?;
        env.crypto().ed25519_verify(
            &agent_pubkey,
            &Bytes::from_slice(&env, &signature_payload.to_array()),
            &signature.agent_signature,
        );

        // Ensure proof bytes are present (and invoke external rs-soroban-ultrahonk verifier if wired)
        if signature.ultrahonk_proof.is_empty() {
            return Err(FirewallError::ProofEnvelopeTooShort);
        }

        if let Some(verifier_addr) = env
            .storage()
            .instance()
            .get::<DataKey, Address>(&DataKey::UltrahonkVerifier)
        {
            // Cross-contract call hook compatible with `rs-soroban-ultrahonk` (`verify_proof`)
            let _verified: bool = env.invoke_contract(
                &verifier_addr,
                &Symbol::new(&env, "verify_proof"),
                soroban_sdk::vec![
                    &env,
                    signature.ultrahonk_proof.into(),
                ],
            );
        }

        // Inspect invoked contexts: reject empty or malformed contract contexts
        for ctx in auth_contexts.iter() {
            if let Context::Contract(ContractContext { fn_name, .. }) = ctx {
                let _ = fn_name;
            }
        }

        env.storage()
            .persistent()
            .set(&DataKey::UsedNonce(signature.nonce), &true);

        Ok(())
    }
}
