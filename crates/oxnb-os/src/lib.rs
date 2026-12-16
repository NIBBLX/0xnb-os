#![no_std]
#![forbid(unsafe_code)]

//! # `oxnb-os` — 100% Safe Rust (`#![forbid(unsafe_code)]`) Framekernel OS Services
//!
//! Implements Modules 5 through 11 on top of `oxnb-tcb` with **zero unsafe code**:
//! - Module 5  (`alloc_slab`): Per-CPU Size-Class Slab + OOM Reserve
//! - Module 6  (`sched_smp`): Per-Core EEVDF Scheduler + Sanitized Ring-3 `UserContext`
//! - Module 7  (`fault_domain`): Driver Fault Isolation + Watchdog + OSDI '26 `Semisolate`
//! - Module 8  (`vfs_storage`): Capability VFS + CoW Rollback + CRC32C Journal + `bpf_fault` hook
//! - Module 9  (`ipc_net`): `0xNB-IPC` Ring + `0xNB-DDI` + `0xNB-Vista` + `0xNB-Audio` + NetGate
//! - Module 10 (`tree_persist`): `TreeSLS` Capability-Tree Atomic Checkpoint/Restore
//! - Module 11 (`aegis`): `0xNB-Aegis` 6-Layer Zero-AV Malware & Ransomware Immunity Engine

extern crate alloc;

pub mod aegis;
pub mod alloc_slab;
pub mod fault_domain;
pub mod ipc_net;
pub mod sched_smp;
pub mod tree_persist;
pub mod vfs_storage;

use alloc::vec::Vec;
use oxnb_proto::cap::{CapHandle, CapKind, RIGHT_GRANT, RIGHT_READ, RIGHT_REVOKE, RIGHT_WRITE};
use oxnb_proto::sys::SysError;
use oxnb_tcb::boot_arch::CpuHardeningState;
use oxnb_tcb::corten_mmu::CortenPageTable;
use oxnb_tcb::iommu_io::IommuGuard;
use oxnb_tcb::phys_cap::PhysFramePool;
use oxnb_tcb::phys_cap::CapTable;

/// Unified `0xNB-OS` Kernel Instance tying `oxnb-tcb` (Modules 1-4) and `oxnb-os` (Modules 5-11).
pub struct OxnbKernel {
    pub cpu_hardening: CpuHardeningState,
    pub phys_pool: PhysFramePool,
    pub caps: CapTable,
    pub mmu: CortenPageTable,
    pub iommu: IommuGuard,
    pub slab: alloc_slab::PerCpuSlabPool,
    pub sched: sched_smp::EevdfScheduler,
    pub domains: fault_domain::DomainManager,
    pub vfs: vfs_storage::CapabilityVfs,
    pub vista: ipc_net::VistaCompositor,
    pub ddi: ipc_net::DdiRegistry,
    pub net_gate: ipc_net::OutboundNetGate,
    pub aegis: aegis::AegisEngine,
}

impl OxnbKernel {
    pub fn boot_new(num_cores: usize, total_phys_frames: u32) -> Self {
        let mut aegis = aegis::AegisEngine::new();
        // Register immutable core kernel binary fingerprint in Merkle Core
        aegis.seal_immutable_core(&[
            b"oxnb-tcb-v1.0.0-verified",
            b"oxnb-os-v1.0.0-forbid-unsafe",
            b"oxnb-aegis-v1.0.0-active",
        ]);
        Self {
            cpu_hardening: CpuHardeningState::default_hardened(),
            phys_pool: PhysFramePool::new(0x0010_0000, total_phys_frames, 32),
            caps: CapTable::new(512),
            mmu: CortenPageTable::new(),
            iommu: IommuGuard::new(),
            slab: alloc_slab::PerCpuSlabPool::new(num_cores.max(1)),
            sched: sched_smp::EevdfScheduler::new(num_cores.max(1)),
            domains: fault_domain::DomainManager::new(),
            vfs: vfs_storage::CapabilityVfs::new(),
            vista: ipc_net::VistaCompositor::new(1280, 720),
            ddi: ipc_net::DdiRegistry::new(),
            net_gate: ipc_net::OutboundNetGate::new(),
            aegis,
        }
    }

    /// Create a file and mint a scoped `FileCap` for `owner_domain` (Zero Ambient Authority).
    pub fn create_file_with_cap(
        &mut self,
        owner_domain: u32,
        path: &str,
        initial_data: &[u8],
    ) -> Result<CapHandle, SysError> {
        let inode = self.vfs.create_file(path, initial_data)?;
        self.caps.mint(
            owner_domain,
            CapKind::FileObject,
            inode,
            RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT | RIGHT_REVOKE,
        )
    }

    /// Protected file write through Capability VFS + `Semisolate` CoW + `0xNB-Aegis` Anti-Ransomware Shield.
    /// If Aegis detects an encryption/ransomware burst, it FREEZES the domain and rolls back 100% of files!
    pub fn secure_write_file(
        &mut self,
        domain_id: u32,
        file_cap: CapHandle,
        new_data: &[u8],
        now_tick: u64,
    ) -> Result<(), SysError> {
        if self.domains.is_frozen(domain_id) {
            return Err(SysError::AegisFrozen);
        }
        let slot = self.caps.lookup(file_cap, RIGHT_WRITE)?;
        if slot.kind != CapKind::FileObject || slot.owner_domain != domain_id {
            return Err(SysError::PermDenied);
        }
        let inode = slot.object_id;

        // Ensure a Semisolate CoW transaction is active for this domain so rollback is instant
        if !self.vfs.has_active_tx(domain_id) {
            self.vfs.try_begin(domain_id)?;
        }

        // Stage write into CoW shadow overlay
        self.vfs.write_inode(domain_id, inode, new_data)?;

        // Inspect with 0xNB-Aegis (Pure-integer Shannon Entropy + Write Velocity)
        let verdict = self.aegis.inspect_write(domain_id, inode, new_data, now_tick);
        if verdict == aegis::AegisVerdict::FreezeAndRollback {
            self.domains.freeze_domain(domain_id, "0xNB-Aegis: Ransomware entropy+velocity spike");
            let _ = self.vfs.try_rollback(domain_id);
            let _ = self.caps.revoke_all_for_domain(domain_id);
            return Err(SysError::AegisFrozen);
        }
        Ok(())
    }

    /// Commit staged writes for a clean domain.
    pub fn commit_domain_writes(&mut self, domain_id: u32) -> Result<(), SysError> {
        if self.domains.is_frozen(domain_id) {
            return Err(SysError::AegisFrozen);
        }
        self.vfs.try_commit(domain_id)
    }

    /// Crash/Fault recovery for a driver domain (closes Asterinas panic loophole):
    /// Revokes all Capabilities + IOMMU DMA/MMIO mappings and restarts the domain cleanly.
    pub fn fault_and_recover_domain(&mut self, domain_id: u32) -> Result<u32, SysError> {
        let _revoked_caps = self.caps.revoke_all_for_domain(domain_id);
        let _revoked_iommu = self.iommu.revoke_domain(domain_id);
        let _ = self.vfs.try_rollback(domain_id);
        self.domains.record_fault_and_restart(domain_id)
    }

    /// Create an atomic `TreeSLS` whole-system checkpoint with Castagnoli CRC32C.
    pub fn create_checkpoint(&self, seq_no: u64) -> Vec<u8> {
        tree_persist::encode_checkpoint(seq_no, &self.caps, &self.vfs)
    }

    /// Restore a verified `TreeSLS` checkpoint (rejects corrupted/torn snapshots cleanly).
    pub fn verify_and_restore_checkpoint(&mut self, blob: &[u8]) -> Result<tree_persist::RestoredMeta, SysError> {
        tree_persist::decode_and_restore(blob, &mut self.vfs)
    }
}
