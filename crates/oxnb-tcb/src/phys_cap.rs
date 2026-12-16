//! Module 2: `phys_cap` — Sensitive vs. Insensitive Physical Frame Allocator (`UFrame`)
//! and Generational Capability Table (`0xNB-CAP`).
//!
//! Security Invariants enforced:
//! - Invariant 1 (Sensitive Split): Kernel stacks, page tables, and TCB state live in
//!   `MemoryClass::Sensitive` and can NEVER be turned into a `UFrame` or exposed to drivers/user.
//! - Invariant 2 (Zero-on-Allocate): Every allocated `UFrame` is scrubbed to 0 before handoff.
//! - Invariant 3 (Generational Revocation): Revoking a capability increments its 20-bit
//!   generation counter so stale handles always fail validation (blocks Use-After-Free).
//! - Invariant 4 (Subset Delegation): `grant()` strictly intersects rights (`old & mask`).

use alloc::vec;
use alloc::vec::Vec;
use oxnb_proto::cap::{CapHandle, CapKind, RIGHT_GRANT, RIGHT_REVOKE};
use oxnb_proto::sys::SysError;
use oxnb_proto::PAGE_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryClass {
    Sensitive,
    Insensitive,
}

/// An untyped, insensitive 4 KiB physical memory frame (`UFrame`).
/// Guaranteed zero-scrubbed on allocation and isolated from TCB sensitive memory.
#[derive(Debug, Clone)]
pub struct UFrame {
    pub paddr: u64,
    pub frame_id: u32,
    pub bytes: Vec<u8>,
}

impl UFrame {
    pub fn zeroed(frame_id: u32, paddr: u64) -> Self {
        Self {
            paddr,
            frame_id,
            bytes: vec![0u8; PAGE_SIZE],
        }
    }

    pub fn scrub(&mut self) {
        self.bytes.fill(0);
    }
}

/// Physical frame pool enforcing Sensitive vs. Insensitive boundary + OOM Emergency Reserve.
pub struct PhysFramePool {
    base_paddr: u64,
    total_frames: u32,
    sensitive_reserved: u32,
    emergency_reserve: u32,
    allocated: Vec<bool>,
    live_insensitive: u32,
}

impl PhysFramePool {
    pub fn new(base_paddr: u64, total_frames: u32, sensitive_reserved: u32) -> Self {
        let mut allocated = vec![false; total_frames as usize];
        let sens = sensitive_reserved.min(total_frames);
        for i in 0..sens as usize {
            allocated[i] = true;
        }
        Self {
            base_paddr,
            total_frames,
            sensitive_reserved: sens,
            emergency_reserve: 4.min(total_frames.saturating_sub(sens)),
            allocated,
            live_insensitive: 0,
        }
    }

    pub fn classify_paddr(&self, paddr: u64) -> MemoryClass {
        let sens_end = self.base_paddr.saturating_add((self.sensitive_reserved as u64).saturating_mul(PAGE_SIZE as u64));
        let pool_end = self.base_paddr.saturating_add((self.total_frames as u64).saturating_mul(PAGE_SIZE as u64));
        if paddr >= sens_end && paddr < pool_end {
            MemoryClass::Insensitive
        } else {
            MemoryClass::Sensitive
        }
    }

    pub fn free_insensitive_frames(&self) -> u32 {
        self.total_frames
            .saturating_sub(self.sensitive_reserved)
            .saturating_sub(self.live_insensitive)
    }

    /// Allocate a zero-scrubbed insensitive `UFrame`. Respects the emergency OOM reserve.
    pub fn alloc_uframe(&mut self, emergency: bool) -> Result<UFrame, SysError> {
        let avail = self.free_insensitive_frames();
        if !emergency && avail <= self.emergency_reserve {
            return Err(SysError::NoMem);
        }
        for i in (self.sensitive_reserved as usize)..(self.total_frames as usize) {
            if !self.allocated[i] {
                self.allocated[i] = true;
                self.live_insensitive += 1;
                let paddr = self.base_paddr + (i as u64) * (PAGE_SIZE as u64);
                return Ok(UFrame::zeroed(i as u32, paddr));
            }
        }
        Err(SysError::NoMem)
    }

    pub fn free_uframe(&mut self, mut frame: UFrame) -> Result<(), SysError> {
        let idx = frame.frame_id as usize;
        if idx < self.sensitive_reserved as usize || idx >= self.total_frames as usize {
            return Err(SysError::PermDenied);
        }
        if !self.allocated[idx] {
            return Err(SysError::Invalid);
        }
        frame.scrub();
        self.allocated[idx] = false;
        self.live_insensitive = self.live_insensitive.saturating_sub(1);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSlot {
    pub kind: CapKind,
    pub object_id: u64,
    pub owner_domain: u32,
    pub generation: u32,
    pub rights: u16,
    pub active: bool,
}

impl CapSlot {
    const EMPTY: Self = Self {
        kind: CapKind::Empty,
        object_id: 0,
        owner_domain: 0,
        generation: 1,
        rights: 0,
        active: false,
    };
}

/// Generational Capability Table enforcing `0xNB-CAP`.
pub struct CapTable {
    slots: Vec<CapSlot>,
}

impl CapTable {
    pub fn new(capacity: usize) -> Self {
        Self {
            slots: vec![CapSlot::EMPTY; capacity.max(16)],
        }
    }

    pub fn mint(
        &mut self,
        owner_domain: u32,
        kind: CapKind,
        object_id: u64,
        rights: u16,
    ) -> Result<CapHandle, SysError> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if idx > 0x0FFF_FFFF {
                return Err(SysError::NoMem);
            }
            if !slot.active {
                slot.kind = kind;
                slot.object_id = object_id;
                slot.owner_domain = owner_domain;
                slot.rights = rights;
                slot.active = true;
                return Ok(CapHandle::pack(idx as u32, slot.generation, rights));
            }
        }
        Err(SysError::NoMem)
    }

    pub fn lookup(&self, handle: CapHandle, required_rights: u16) -> Result<CapSlot, SysError> {
        if !handle.is_valid() {
            return Err(SysError::BadCap);
        }
        let idx = handle.slot() as usize;
        let slot = self.slots.get(idx).ok_or(SysError::BadCap)?;
        if !slot.active || slot.generation != handle.generation() {
            return Err(SysError::BadCap);
        }
        let effective_rights = slot.rights & handle.rights();
        if (effective_rights & required_rights) != required_rights {
            return Err(SysError::PermDenied);
        }
        Ok(*slot)
    }

    /// Delegate a capability to `target_domain` with strictly attenuated rights.
    pub fn grant(
        &mut self,
        handle: CapHandle,
        target_domain: u32,
        rights_mask: u16,
    ) -> Result<CapHandle, SysError> {
        let slot = self.lookup(handle, RIGHT_GRANT)?;
        let delegated_rights = (slot.rights & handle.rights()) & rights_mask;
        self.mint(target_domain, slot.kind, slot.object_id, delegated_rights)
    }

    /// Revoke a capability and bump its generation counter (invalidating all copies).
    pub fn revoke(&mut self, handle: CapHandle) -> Result<(), SysError> {
        let _ = self.lookup(handle, RIGHT_REVOKE)?;
        let idx = handle.slot() as usize;
        let slot = &mut self.slots[idx];
        slot.active = false;
        slot.kind = CapKind::Empty;
        slot.generation = slot.generation.wrapping_add(1).max(1) & 0x000F_FFFF;
        if slot.generation == 0 {
            slot.generation = 1;
        }
        Ok(())
    }

    /// Force-revoke every capability owned by a crashed/malicious domain.
    pub fn revoke_all_for_domain(&mut self, domain_id: u32) -> usize {
        let mut revoked = 0;
        for slot in self.slots.iter_mut() {
            if slot.active && slot.owner_domain == domain_id {
                slot.active = false;
                slot.kind = CapKind::Empty;
                slot.generation = slot.generation.wrapping_add(1).max(1) & 0x000F_FFFF;
                if slot.generation == 0 {
                    slot.generation = 1;
                }
                revoked += 1;
            }
        }
        revoked
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    pub fn snapshot_active(&self) -> Vec<(u32, CapSlot)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.active)
            .map(|(i, s)| (i as u32, *s))
            .collect()
    }
}
