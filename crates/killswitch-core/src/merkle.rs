//! Clean-Room RFC 6962 Cryptographic Merkle Audit Trail for KillSwitch.
//!
//! Implements domain-separated SHA-256 RFC 6962 trees (`0x00 || leaf`, `0x01 || left || right`),
//! Ed25519 Signed Tree Heads (STH), O(log N) inclusion proofs, append-only consistency proofs,
//! BLAKE3 leaf commitments, and strict `n >= 3` reproducibility gating before promoting entries.

use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use killswitch_types::epistemic::{EpistemicState, ReproducibilityProof};
use killswitch_types::errors::{KillSwitchError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// RFC 6962 Section 2.1 domain-separation prefixes.
const LEAF_DOMAIN_PREFIX: u8 = 0x00;
const INTERIOR_DOMAIN_PREFIX: u8 = 0x01;
const STH_CANONICAL_PREFIX: &str = "killswitch_rfc6962_sth_v1";

/// Step inside an RFC 6962 Merkle inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    pub sibling_hash_hex: String,
    pub sibling_on_right: bool,
}

/// Complete O(log N) inclusion proof for a specific leaf index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash_hex: String,
    pub root_hash_hex: String,
    pub steps: Vec<ProofStep>,
}

/// Append-only consistency proof linking a prior tree size/root to the current size/root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub first_size: usize,
    pub second_size: usize,
    pub first_root_hex: String,
    pub second_root_hex: String,
    pub prefix_leaf_hashes_hex: Vec<String>,
    pub append_leaf_hashes_hex: Vec<String>,
}

/// Ed25519-signed RFC 6962 Signed Tree Head (STH).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    pub version: String,
    pub tree_size: usize,
    pub timestamp_ms: i64,
    pub sha256_root_hash: String,
    pub blake3_root_commitment: String,
    pub verifying_key_hex: String,
    pub ed25519_signature_hex: String,
}

impl SignedTreeHead {
    fn canonical_payload(tree_size: usize, timestamp_ms: i64, sha256_root_hash: &str) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}",
            STH_CANONICAL_PREFIX, tree_size, timestamp_ms, sha256_root_hash
        )
        .into_bytes()
    }

    pub fn sign(
        tree_size: usize,
        sha256_root_hash: &str,
        blake3_root_commitment: &str,
        signing_key: &SigningKey,
        timestamp_ms: Option<i64>,
    ) -> Self {
        let ts = timestamp_ms.unwrap_or_else(|| Utc::now().timestamp_millis());
        let msg = Self::canonical_payload(tree_size, ts, sha256_root_hash);
        let sig = signing_key.sign(&msg);
        let vk_bytes = signing_key.verifying_key().to_bytes();

        Self {
            version: "v1".to_string(),
            tree_size,
            timestamp_ms: ts,
            sha256_root_hash: sha256_root_hash.to_string(),
            blake3_root_commitment: blake3_root_commitment.to_string(),
            verifying_key_hex: hex::encode(vk_bytes),
            ed25519_signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    /// Verifies the Ed25519 signature against the embedded or expected verifying key.
    pub fn verify(&self, expected_vk: Option<&VerifyingKey>) -> bool {
        let Ok(vk_bytes) = hex::decode(&self.verifying_key_hex) else {
            return false;
        };
        let Ok(vk_arr): std::result::Result<[u8; 32], _> = vk_bytes.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&vk_arr) else {
            return false;
        };
        if let Some(exp) = expected_vk {
            if !bool::from(vk.to_bytes().ct_eq(&exp.to_bytes())) {
                return false;
            }
        }
        let Ok(sig_bytes) = hex::decode(&self.ed25519_signature_hex) else {
            return false;
        };
        let Ok(sig_arr): std::result::Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let msg =
            Self::canonical_payload(self.tree_size, self.timestamp_ms, &self.sha256_root_hash);
        vk.verify_strict(&msg, &sig).is_ok()
    }
}

/// Canonical status recorded inside a containment audit leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContainmentLeafStatus {
    ProvenContainment,
    StaticInvariantVerified,
    NonReproducibleTransient,
}

/// Cryptographic audit leaf for an adjudicated containment verdict or rule promotion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainmentAuditLeaf {
    pub index: usize,
    pub entry_id: String,
    pub target_name: String,
    pub evidence_sha256: String,
    pub blake3_commitment: String,
    pub reproducibility: ReproducibilityProof,
    pub epistemic_state: EpistemicState,
    pub status: ContainmentLeafStatus,
    pub timestamp_ms: i64,
}

impl ContainmentAuditLeaf {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "leaf_kind": "containment_audit_v1",
            "index": self.index,
            "entry_id": self.entry_id,
            "target_name": self.target_name,
            "evidence_sha256": self.evidence_sha256,
            "blake3_commitment": self.blake3_commitment,
            "attempts": self.reproducibility.attempts,
            "successes": self.reproducibility.successes,
            "epistemic_state": self.epistemic_state.as_str(),
            "status": format!("{:?}", self.status),
            "timestamp_ms": self.timestamp_ms,
        }))
        .unwrap_or_default()
    }

    pub fn leaf_hash_bytes(&self) -> [u8; 32] {
        hash_leaf(&self.canonical_bytes())
    }

    pub fn leaf_hash_hex(&self) -> String {
        hex::encode(self.leaf_hash_bytes())
    }
}

/// Cryptographic audit leaf for a scrubbed RL / Harness² trajectory record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryAuditLeaf {
    pub index: usize,
    pub run_id: String,
    pub tool_or_rule_name: String,
    pub decision: String,
    pub input_sha256: String,
    pub output_sha256: String,
    pub timestamp_ms: i64,
}

impl TrajectoryAuditLeaf {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "leaf_kind": "trajectory_audit_v1",
            "index": self.index,
            "run_id": self.run_id,
            "tool_or_rule_name": self.tool_or_rule_name,
            "decision": self.decision,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "timestamp_ms": self.timestamp_ms,
        }))
        .unwrap_or_default()
    }

    pub fn leaf_hash_bytes(&self) -> [u8; 32] {
        hash_leaf(&self.canonical_bytes())
    }
}

/// Computes `SHA256(0x00 || data)` per RFC 6962 Section 2.1.
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([LEAF_DOMAIN_PREFIX]);
    h.update(data);
    h.finalize().into()
}

/// Computes `SHA256(0x01 || left || right)` per RFC 6962 Section 2.1.
pub fn hash_interior(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([INTERIOR_DOMAIN_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Largest power of 2 strictly less than `n` (`n >= 2`).
fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Canonical recursive RFC 6962 Merkle Tree Hash `MTH(D[0..n])`.
pub fn compute_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => Sha256::digest([]).into(),
        1 => leaf_hashes[0],
        n => {
            let k = largest_pow2_lt(n);
            let left = compute_merkle_root(&leaf_hashes[..k]);
            let right = compute_merkle_root(&leaf_hashes[k..]);
            hash_interior(&left, &right)
        }
    }
}

fn build_inclusion_steps(leaf_hashes: &[[u8; 32]], leaf_index: usize, steps: &mut Vec<ProofStep>) {
    let n = leaf_hashes.len();
    if n <= 1 {
        return;
    }
    let k = largest_pow2_lt(n);
    if leaf_index < k {
        build_inclusion_steps(&leaf_hashes[..k], leaf_index, steps);
        let right_root = compute_merkle_root(&leaf_hashes[k..]);
        steps.push(ProofStep {
            sibling_hash_hex: hex::encode(right_root),
            sibling_on_right: true,
        });
    } else {
        build_inclusion_steps(&leaf_hashes[k..], leaf_index - k, steps);
        let left_root = compute_merkle_root(&leaf_hashes[..k]);
        steps.push(ProofStep {
            sibling_hash_hex: hex::encode(left_root),
            sibling_on_right: false,
        });
    }
}

/// Stateful RFC 6962 Merkle Audit Log persisted by KillSwitch core/server.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MerkleAuditLog {
    pub containment_leaves: Vec<ContainmentAuditLeaf>,
    pub trajectory_leaves: Vec<TrajectoryAuditLeaf>,
    leaf_hashes_hex: Vec<String>,
}

impl MerkleAuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn tree_size(&self) -> usize {
        self.leaf_hashes_hex.len()
    }

    pub fn leaf_hashes_bytes(&self) -> Result<Vec<[u8; 32]>> {
        let mut out = Vec::with_capacity(self.leaf_hashes_hex.len());
        for hex_str in &self.leaf_hashes_hex {
            let raw = hex::decode(hex_str).map_err(|e| {
                KillSwitchError::LedgerSerializationError(format!("Invalid leaf hash hex: {}", e))
            })?;
            let arr: [u8; 32] = raw.try_into().map_err(|_| {
                KillSwitchError::LedgerSerializationError("Invalid 32-byte digest".to_string())
            })?;
            out.push(arr);
        }
        Ok(out)
    }

    /// Computes the current RFC 6962 SHA-256 Merkle root hex string.
    pub fn merkle_root_hex(&self) -> String {
        let hashes = self.leaf_hashes_bytes().unwrap_or_default();
        hex::encode(compute_merkle_root(&hashes))
    }

    /// Computes a deterministic BLAKE3 commitment over all ordered leaf hashes.
    pub fn blake3_root_commitment(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"killswitch_merkle_root_b3_v1|");
        for h in &self.leaf_hashes_hex {
            hasher.update(h.as_bytes());
            hasher.update(b"|");
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Appends a containment finding/rule promotion after enforcing `n >= 3` strict reproducibility.
    /// Non-reproducible or flaky evidence (`2/3`, `<3` trials) is downgraded to `NonReproducibleTransient`.
    pub fn append_containment_leaf(
        &mut self,
        entry_id: impl Into<String>,
        target_name: impl Into<String>,
        evidence_bytes: &[u8],
        reproducibility: ReproducibilityProof,
        epistemic_state: EpistemicState,
    ) -> ContainmentAuditLeaf {
        let evidence_sha256 = hex::encode(Sha256::digest(evidence_bytes));
        let blake3_commitment = blake3::hash(evidence_bytes).to_hex().to_string();

        let status = if epistemic_state == EpistemicState::ProvenRuntime
            && reproducibility.is_strictly_reproducible()
        {
            ContainmentLeafStatus::ProvenContainment
        } else if epistemic_state == EpistemicState::ProvenStaticInvariant
            && !reproducibility.is_flaky()
        {
            ContainmentLeafStatus::StaticInvariantVerified
        } else {
            ContainmentLeafStatus::NonReproducibleTransient
        };

        let index = self.containment_leaves.len();
        let leaf = ContainmentAuditLeaf {
            index,
            entry_id: entry_id.into(),
            target_name: target_name.into(),
            evidence_sha256,
            blake3_commitment,
            reproducibility,
            epistemic_state: if status == ContainmentLeafStatus::NonReproducibleTransient
                && matches!(
                    epistemic_state,
                    EpistemicState::ProvenRuntime | EpistemicState::ProvenStaticInvariant
                ) {
                EpistemicState::Unresolved
            } else {
                epistemic_state
            },
            status,
            timestamp_ms: Utc::now().timestamp_millis(),
        };

        let leaf_hex = leaf.leaf_hash_hex();
        self.containment_leaves.push(leaf.clone());
        self.leaf_hashes_hex.push(leaf_hex);
        leaf
    }

    /// Appends a scrubbed trajectory leaf to the Merkle log.
    pub fn append_trajectory_leaf(
        &mut self,
        run_id: impl Into<String>,
        tool_or_rule_name: impl Into<String>,
        decision: impl Into<String>,
        scrubbed_input: &[u8],
        scrubbed_output: &[u8],
    ) -> TrajectoryAuditLeaf {
        let index = self.trajectory_leaves.len();
        let leaf = TrajectoryAuditLeaf {
            index,
            run_id: run_id.into(),
            tool_or_rule_name: tool_or_rule_name.into(),
            decision: decision.into(),
            input_sha256: hex::encode(Sha256::digest(scrubbed_input)),
            output_sha256: hex::encode(Sha256::digest(scrubbed_output)),
            timestamp_ms: Utc::now().timestamp_millis(),
        };
        let leaf_hex = hex::encode(leaf.leaf_hash_bytes());
        self.trajectory_leaves.push(leaf.clone());
        self.leaf_hashes_hex.push(leaf_hex);
        leaf
    }

    pub fn sign_tree_head(
        &self,
        signing_key: &SigningKey,
        timestamp_ms: Option<i64>,
    ) -> SignedTreeHead {
        SignedTreeHead::sign(
            self.tree_size(),
            &self.merkle_root_hex(),
            &self.blake3_root_commitment(),
            signing_key,
            timestamp_ms,
        )
    }

    pub fn generate_inclusion_proof(&self, tree_leaf_index: usize) -> Result<InclusionProof> {
        let hashes = self.leaf_hashes_bytes()?;
        if tree_leaf_index >= hashes.len() {
            return Err(KillSwitchError::LedgerSerializationError(format!(
                "Leaf index {} out of bounds for tree size {}",
                tree_leaf_index,
                hashes.len()
            )));
        }
        let root_hash_hex = hex::encode(compute_merkle_root(&hashes));
        let mut steps = Vec::new();
        build_inclusion_steps(&hashes, tree_leaf_index, &mut steps);
        Ok(InclusionProof {
            leaf_index: tree_leaf_index,
            tree_size: hashes.len(),
            leaf_hash_hex: hex::encode(hashes[tree_leaf_index]),
            root_hash_hex,
            steps,
        })
    }

    pub fn verify_inclusion_proof(proof: &InclusionProof) -> bool {
        let Ok(leaf_raw) = hex::decode(&proof.leaf_hash_hex) else {
            return false;
        };
        let Ok(mut cur): std::result::Result<[u8; 32], _> = leaf_raw.try_into() else {
            return false;
        };
        for step in &proof.steps {
            let Ok(sib_raw) = hex::decode(&step.sibling_hash_hex) else {
                return false;
            };
            let Ok(sib): std::result::Result<[u8; 32], _> = sib_raw.try_into() else {
                return false;
            };
            cur = if step.sibling_on_right {
                hash_interior(&cur, &sib)
            } else {
                hash_interior(&sib, &cur)
            };
        }
        let Ok(exp_raw) = hex::decode(&proof.root_hash_hex) else {
            return false;
        };
        let Ok(exp): std::result::Result<[u8; 32], _> = exp_raw.try_into() else {
            return false;
        };
        bool::from(cur.ct_eq(&exp))
    }

    pub fn generate_consistency_proof(&self, first_size: usize) -> Result<ConsistencyProof> {
        let second_size = self.leaf_hashes_hex.len();
        if first_size > second_size {
            return Err(KillSwitchError::LedgerSerializationError(format!(
                "Invalid first_size {} for tree size {}",
                first_size, second_size
            )));
        }
        let hashes = self.leaf_hashes_bytes()?;
        let first_root_hex = hex::encode(compute_merkle_root(&hashes[..first_size]));
        let second_root_hex = hex::encode(compute_merkle_root(&hashes));
        Ok(ConsistencyProof {
            first_size,
            second_size,
            first_root_hex,
            second_root_hex,
            prefix_leaf_hashes_hex: self.leaf_hashes_hex[..first_size].to_vec(),
            append_leaf_hashes_hex: self.leaf_hashes_hex[first_size..].to_vec(),
        })
    }

    pub fn verify_consistency_proof(proof: &ConsistencyProof) -> bool {
        if proof.first_size > proof.second_size
            || proof.prefix_leaf_hashes_hex.len() != proof.first_size
            || proof.prefix_leaf_hashes_hex.len() + proof.append_leaf_hashes_hex.len()
                != proof.second_size
        {
            return false;
        }
        let parse = |slice: &[String]| -> Option<Vec<[u8; 32]>> {
            let mut out = Vec::with_capacity(slice.len());
            for s in slice {
                let b = hex::decode(s).ok()?;
                let arr: [u8; 32] = b.try_into().ok()?;
                out.push(arr);
            }
            Some(out)
        };
        let (Some(prefix), Some(append)) = (
            parse(&proof.prefix_leaf_hashes_hex),
            parse(&proof.append_leaf_hashes_hex),
        ) else {
            return false;
        };
        let computed_first = compute_merkle_root(&prefix);
        let mut combined = prefix;
        combined.extend(append);
        let computed_second = compute_merkle_root(&combined);

        let (Ok(exp_first_raw), Ok(exp_second_raw)) = (
            hex::decode(&proof.first_root_hex),
            hex::decode(&proof.second_root_hex),
        ) else {
            return false;
        };
        let (Ok(exp_first), Ok(exp_second)): (
            std::result::Result<[u8; 32], _>,
            std::result::Result<[u8; 32], _>,
        ) = (exp_first_raw.try_into(), exp_second_raw.try_into()) else {
            return false;
        };
        bool::from(computed_first.ct_eq(&exp_first) & computed_second.ct_eq(&exp_second))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6962_domain_separation_and_inclusion_proofs() {
        // Leaf hash with 0x00 must differ from interior node hash with 0x01
        let d0 = hash_leaf(b"same-bytes");
        let mut fake_node_payload = [0u8; 64];
        fake_node_payload[..32].copy_from_slice(&d0);
        fake_node_payload[32..].copy_from_slice(&d0);
        assert_ne!(hash_leaf(&fake_node_payload), hash_interior(&d0, &d0));

        let mut log = MerkleAuditLog::new();
        for i in 0..7usize {
            let leaf = log.append_containment_leaf(
                format!("rule-{}", i),
                "ebpf_escape",
                format!("evidence-payload-{}", i).as_bytes(),
                ReproducibilityProof::new(3, 3),
                EpistemicState::ProvenRuntime,
            );
            assert_eq!(leaf.status, ContainmentLeafStatus::ProvenContainment);
        }

        // Inclusion proofs across all 7 indices in an odd-sized tree must verify
        for idx in 0..7usize {
            let proof = log.generate_inclusion_proof(idx).unwrap();
            assert!(MerkleAuditLog::verify_inclusion_proof(&proof));

            let mut tampered = proof.clone();
            tampered.leaf_hash_hex = "00".repeat(32);
            assert!(!MerkleAuditLog::verify_inclusion_proof(&tampered));
        }

        // Append-only consistency proof + Ed25519 SignedTreeHead
        let root_at_7 = log.merkle_root_hex();
        assert_ne!(root_at_7, "");
        log.append_trajectory_leaf("run-1", "yara_edr_rules", "PERMITTED", b"input", b"output");
        let cons = log.generate_consistency_proof(7).unwrap();
        assert_eq!(cons.first_root_hex, root_at_7);
        assert!(MerkleAuditLog::verify_consistency_proof(&cons));

        let signing_key = SigningKey::from_bytes(&[17u8; 32]);
        let sth = log.sign_tree_head(&signing_key, Some(1_762_000_000_000));
        assert!(sth.verify(Some(&signing_key.verifying_key())));
        let mut bad_sth = sth.clone();
        bad_sth.tree_size = 999;
        assert!(!bad_sth.verify(Some(&signing_key.verifying_key())));
    }

    #[test]
    fn test_merkle_downgrades_flaky_2_of_3_claims() {
        let mut log = MerkleAuditLog::new();
        let leaf = log.append_containment_leaf(
            "flaky-1",
            "proc_x",
            b"evidence",
            ReproducibilityProof::new(3, 2),
            EpistemicState::ProvenRuntime,
        );
        assert_eq!(leaf.status, ContainmentLeafStatus::NonReproducibleTransient);
        assert_eq!(leaf.epistemic_state, EpistemicState::Unresolved);
    }
}
