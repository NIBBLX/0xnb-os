//! Module 11: `aegis` — `0xNB-Aegis` 6-Layer Kernel-Native Zero-AV Immunity Engine.
//!
//! Eliminates third-party antivirus bloat by enforcing structural immunity inside the kernel:
//! - Layer 1: Signed/Hashed Execution Gate (SHA-256 allowlist + `W^X`)
//! - Layer 2: Zero Ambient Authority (enforced via `0xNB-CAP`)
//! - Layer 3: In-Kernel Anti-Ransomware Shield (Pure-integer Shannon Entropy + Write Velocity
//!            -> automatic domain FREEZE + 100% `Semisolate` CoW file rollback)
//! - Layer 4: Immutable OS Core Merkle-Tree Verification (anti-rootkit/bootkit)
//! - Layer 5: BYOVD (Ring-3 + IOMMU) & Keylogger (`0xNB-Vista`) protection
//! - Layer 6: Default-Deny Outbound `NetCap` C2 blocker

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use oxnb_proto::crypto::{sha256, shannon_entropy_milli};
use oxnb_proto::sys::SysError;

/// Threshold: 7.000 bits/byte (7000 milli-bits) indicates encrypted/high-entropy ciphertext.
pub const RANSOMWARE_ENTROPY_THRESHOLD_MILLI: u32 = 7000;
/// Trigger auto-freeze + rollback when a domain writes >= 3 distinct high-entropy files
/// inside a 100-tick burst window.
pub const RANSOMWARE_VELOCITY_COUNT: usize = 3;
pub const RANSOMWARE_WINDOW_TICKS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AegisVerdict {
    Allow,
    FreezeAndRollback,
}

#[derive(Debug, Clone)]
struct DomainWriteHistory {
    high_entropy_events: Vec<(u64, u64)>, // (tick, inode)
}

pub struct AegisEngine {
    trusted_exec_hashes: BTreeSet<[u8; 32]>,
    core_merkle_root: [u8; 32],
    domain_history: BTreeMap<u32, DomainWriteHistory>,
    pub blocked_unsigned_execs: u64,
    pub ransomware_freezes: u64,
    pub merkle_verifications: u64,
}

impl AegisEngine {
    pub fn new() -> Self {
        Self {
            trusted_exec_hashes: BTreeSet::new(),
            core_merkle_root: [0u8; 32],
            domain_history: BTreeMap::new(),
            blocked_unsigned_execs: 0,
            ransomware_freezes: 0,
            merkle_verifications: 0,
        }
    }

    /// Compute and seal the Immutable OS Core Merkle Root (Layer 4).
    pub fn seal_immutable_core(&mut self, core_segments: &[&[u8]]) -> [u8; 32] {
        self.core_merkle_root = Self::compute_merkle_root(core_segments);
        self.core_merkle_root
    }

    /// Verify OS Core segments against the sealed Merkle Root (detects any rootkit tampering).
    pub fn verify_immutable_core(&mut self, core_segments: &[&[u8]]) -> bool {
        self.merkle_verifications += 1;
        Self::compute_merkle_root(core_segments) == self.core_merkle_root
    }

    fn compute_merkle_root(segments: &[&[u8]]) -> [u8; 32] {
        if segments.is_empty() {
            return sha256(b"");
        }
        let mut level: Vec<[u8; 32]> = segments.iter().map(|s| sha256(s)).collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity((level.len() + 1) / 2);
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() { level[i + 1] } else { left };
                let mut pair = [0u8; 64];
                pair[..32].copy_from_slice(&left);
                pair[32..].copy_from_slice(&right);
                next.push(sha256(&pair));
                i += 2;
            }
            level = next;
        }
        level[0]
    }

    /// Register a trusted signed/verified executable binary SHA-256 (Layer 1).
    pub fn allow_executable(&mut self, binary_bytes: &[u8]) -> [u8; 32] {
        let digest = sha256(binary_bytes);
        self.trusted_exec_hashes.insert(digest);
        digest
    }

    /// Gate binary execution: rejects any unsigned/unverified downloaded payload or shellcode.
    pub fn verify_exec(&mut self, binary_bytes: &[u8]) -> Result<[u8; 32], SysError> {
        let digest = sha256(binary_bytes);
        if self.trusted_exec_hashes.contains(&digest) {
            Ok(digest)
        } else {
            self.blocked_unsigned_execs += 1;
            Err(SysError::PermDenied)
        }
    }

    /// Layer 3: Real-time In-Kernel Anti-Ransomware Detector (Zero-AI, Zero-Float).
    /// Measures pure-integer Shannon entropy + write velocity across distinct inodes.
    pub fn inspect_write(
        &mut self,
        domain_id: u32,
        inode: u64,
        data: &[u8],
        now_tick: u64,
    ) -> AegisVerdict {
        if data.len() < 64 {
            return AegisVerdict::Allow;
        }
        // Chunked max-entropy (256B windows): defeats zero-padding entropy dilution attacks
        let mut max_ent_milli = shannon_entropy_milli(data);
        if data.len() >= 256 {
            for chunk in data.chunks(256) {
                if chunk.len() >= 128 {
                    let c_ent = shannon_entropy_milli(chunk);
                    if c_ent > max_ent_milli {
                        max_ent_milli = c_ent;
                    }
                }
            }
        }
        if max_ent_milli < RANSOMWARE_ENTROPY_THRESHOLD_MILLI {
            return AegisVerdict::Allow;
        }

        let hist = self.domain_history.entry(domain_id).or_insert(DomainWriteHistory {
            high_entropy_events: Vec::new(),
        });
        let cutoff = now_tick.saturating_sub(RANSOMWARE_WINDOW_TICKS);
        hist.high_entropy_events.retain(|&(t, ino)| t >= cutoff && ino != inode);
        if hist.high_entropy_events.len() < 64 {
            hist.high_entropy_events.push((now_tick, inode));
        }

        let mut distinct_inodes = BTreeSet::new();
        for &(_, ino) in &hist.high_entropy_events {
            distinct_inodes.insert(ino);
        }

        if distinct_inodes.len() >= RANSOMWARE_VELOCITY_COUNT {
            self.ransomware_freezes += 1;
            return AegisVerdict::FreezeAndRollback;
        }
        AegisVerdict::Allow
    }
}
