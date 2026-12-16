//! Module 3: `corten_mmu` — Single-Level Transactional Page-Table Manager
//! (Inspired by `CortenMM`, SOSP 2025 Best Paper).
//!
//! Eliminates the dual software-VMA + hardware-PT lock bottleneck by managing
//! page-table entries directly through a single-level transactional cursor with:
//! - Strict `W^X` (Write XOR Execute) enforcement at PTE level
//! - Canonical user-address & overflow validation (`USER_ADDR_MAX`)
//! - Copy-on-Write (`CoW`) page tagging for `Semisolate` rollback & `fork`
//! - SMP TLB Shootdown IPI tracking

use alloc::collections::BTreeMap;
use oxnb_proto::sys::SysError;
use oxnb_proto::{PAGE_SIZE, USER_ADDR_MAX};

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_COW: u64 = 1 << 9; // OS-available bit 9 on x86_64
pub const PTE_NO_EXEC: u64 = 1 << 63; // x86_64 NX bit

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePerms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub user: bool,
    pub cow: bool,
}

impl PagePerms {
    pub const fn ro_user() -> Self {
        Self { read: true, write: false, exec: false, user: true, cow: false }
    }
    pub const fn rw_user() -> Self {
        Self { read: true, write: true, exec: false, user: true, cow: false }
    }
    pub const fn rx_user() -> Self {
        Self { read: true, write: false, exec: true, user: true, cow: false }
    }
    pub const fn rwx_illegal() -> Self {
        Self { read: true, write: true, exec: true, user: true, cow: false }
    }

    pub const fn to_pte_flags(self) -> Result<u64, SysError> {
        // Strict Hardware-Level W^X invariant: a page can NEVER be both Writable and Executable.
        if self.write && self.exec {
            return Err(SysError::WxViolation);
        }
        let mut flags = PTE_PRESENT;
        if self.write && !self.cow {
            flags |= PTE_WRITABLE;
        }
        if self.user {
            flags |= PTE_USER;
        }
        if self.cow {
            flags |= PTE_COW;
        }
        if !self.exec {
            flags |= PTE_NO_EXEC;
        }
        Ok(flags)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PteEntry {
    pub paddr: u64,
    pub flags: u64,
    pub dirty: bool,
}

/// Validate a user virtual address range against canonical bounds and integer overflow.
pub fn validate_user_range(vaddr: u64, len: u64) -> Result<(), SysError> {
    if len == 0 {
        return Ok(());
    }
    let end = vaddr.checked_add(len).ok_or(SysError::Fault)?;
    if vaddr >= USER_ADDR_MAX || end > USER_ADDR_MAX {
        return Err(SysError::Fault);
    }
    Ok(())
}

/// Single-level transactional page table (no separate VMA tree).
#[derive(Debug, Clone)]
pub struct CortenPageTable {
    entries: BTreeMap<u64, PteEntry>,
    pub tlb_shootdowns: u64,
    pub wx_blocks: u64,
}

impl CortenPageTable {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            tlb_shootdowns: 0,
            wx_blocks: 0,
        }
    }

    /// Map a 4 KiB page directly in the single-level page table.
    pub fn map_page(&mut self, vaddr: u64, paddr: u64, perms: PagePerms) -> Result<(), SysError> {
        if (vaddr as usize) % PAGE_SIZE != 0 || (paddr as usize) % PAGE_SIZE != 0 {
            return Err(SysError::Invalid);
        }
        if perms.user {
            validate_user_range(vaddr, PAGE_SIZE as u64)?;
        }
        let flags = match perms.to_pte_flags() {
            Ok(f) => f,
            Err(SysError::WxViolation) => {
                self.wx_blocks += 1;
                return Err(SysError::WxViolation);
            }
            Err(e) => return Err(e),
        };
        if self.entries.contains_key(&vaddr) {
            return Err(SysError::Busy);
        }
        self.entries.insert(vaddr, PteEntry { paddr, flags, dirty: false });
        Ok(())
    }

    /// Change permissions atomically (still enforcing W^X) and trigger SMP TLB shootdown.
    pub fn protect_page(&mut self, vaddr: u64, perms: PagePerms) -> Result<(), SysError> {
        let flags = match perms.to_pte_flags() {
            Ok(f) => f,
            Err(SysError::WxViolation) => {
                self.wx_blocks += 1;
                return Err(SysError::WxViolation);
            }
            Err(e) => return Err(e),
        };
        let entry = self.entries.get_mut(&vaddr).ok_or(SysError::NoEnt)?;
        entry.flags = flags;
        self.tlb_shootdowns += 1;
        Ok(())
    }

    /// Unmap a page and issue SMP TLB shootdown.
    pub fn unmap_page(&mut self, vaddr: u64) -> Result<PteEntry, SysError> {
        let removed = self.entries.remove(&vaddr).ok_or(SysError::NoEnt)?;
        self.tlb_shootdowns += 1;
        Ok(removed)
    }

    /// Mark all writable user pages Copy-on-Write (for `Semisolate` Try/Rollback or `fork`).
    pub fn mark_all_cow(&mut self) -> usize {
        let mut count = 0;
        for entry in self.entries.values_mut() {
            if (entry.flags & PTE_WRITABLE) != 0 {
                entry.flags &= !PTE_WRITABLE;
                entry.flags |= PTE_COW;
                count += 1;
            }
        }
        if count > 0 {
            self.tlb_shootdowns += 1;
        }
        count
    }

    /// Resolve a CoW write fault by binding a fresh `UFrame` physical address.
    pub fn resolve_cow_fault(&mut self, vaddr: u64, new_paddr: u64) -> Result<u64, SysError> {
        let entry = self.entries.get_mut(&vaddr).ok_or(SysError::Fault)?;
        if (entry.flags & PTE_COW) == 0 {
            return Err(SysError::PermDenied);
        }
        let old_paddr = entry.paddr;
        entry.paddr = new_paddr;
        entry.flags = (entry.flags & !PTE_COW) | PTE_WRITABLE;
        entry.dirty = true;
        self.tlb_shootdowns += 1;
        Ok(old_paddr)
    }

    pub fn translate(&self, vaddr: u64) -> Option<PteEntry> {
        let aligned = vaddr & !(PAGE_SIZE as u64 - 1);
        self.entries.get(&aligned).copied()
    }

    pub fn mapped_pages(&self) -> usize {
        self.entries.len()
    }

    pub fn dirty_pages(&self) -> usize {
        self.entries.values().filter(|e| e.dirty).count()
    }
}
