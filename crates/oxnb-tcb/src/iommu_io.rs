//! Module 4: `iommu_io` — Default-Deny IOMMU DMA Guard & Sensitive MMIO/PIO Classifier.
//!
//! Enforces:
//! - No physical memory is DMA-accessible by default.
//! - Drivers can map DMA ONLY over `MemoryClass::Insensitive` `UFrame` pages.
//! - Sensitive core device I/O ranges (APIC, IOMMU, PIC, CMOS) cannot be mapped by drivers.

use alloc::collections::BTreeMap;
use oxnb_proto::sys::SysError;
use crate::phys_cap::{MemoryClass, PhysFramePool, UFrame};

/// Sensitive x86_64 MMIO base addresses (Local APIC, IOAPIC, Intel VT-d IOMMU).
pub const LAPIC_MMIO_BASE: u64 = 0xFEE0_0000;
pub const IOAPIC_MMIO_BASE: u64 = 0xFEC0_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaMapping {
    pub domain_id: u32,
    pub iova: u64,
    pub paddr: u64,
    pub len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioRegion {
    pub domain_id: u32,
    pub base: u64,
    pub len: usize,
}

/// Default-Deny IOMMU & MMIO Guard.
pub struct IommuGuard {
    dma_table: BTreeMap<(u32, u64), DmaMapping>,
    mmio_table: BTreeMap<(u32, u64), MmioRegion>,
    pub blocked_dma_attempts: u64,
    pub blocked_mmio_attempts: u64,
}

impl IommuGuard {
    pub fn new() -> Self {
        Self {
            dma_table: BTreeMap::new(),
            mmio_table: BTreeMap::new(),
            blocked_dma_attempts: 0,
            blocked_mmio_attempts: 0,
        }
    }

    pub fn is_sensitive_mmio(base: u64, len: usize) -> bool {
        let end = base.saturating_add(len as u64);
        // Block LAPIC, IOAPIC, and upper firmware/TPM regions (>= 0xFEC0_0000)
        end > IOAPIC_MMIO_BASE || base >= IOAPIC_MMIO_BASE
    }

    pub fn is_sensitive_port(port: u16) -> bool {
        // Block PIC (0x20..0x21, 0xA0..0xA1), CMOS/RTC (0x70..0x71), PIT (0x40..0x43)
        matches!(port, 0x20..=0x21 | 0x40..=0x43 | 0x70..=0x71 | 0xA0..=0xA1)
    }

    /// Map an insensitive `UFrame` for device DMA. Rejects any sensitive kernel physical address.
    pub fn map_dma_uframe(
        &mut self,
        pool: &PhysFramePool,
        domain_id: u32,
        iova: u64,
        frame: &UFrame,
    ) -> Result<DmaMapping, SysError> {
        if pool.classify_paddr(frame.paddr) == MemoryClass::Sensitive {
            self.blocked_dma_attempts += 1;
            return Err(SysError::PermDenied);
        }
        let mapping = DmaMapping {
            domain_id,
            iova,
            paddr: frame.paddr,
            len: frame.bytes.len(),
        };
        self.dma_table.insert((domain_id, iova), mapping);
        Ok(mapping)
    }

    /// Attempt to map an arbitrary raw physical address (used to test BYOVD / rogue DMA defense).
    pub fn try_map_raw_dma(
        &mut self,
        pool: &PhysFramePool,
        domain_id: u32,
        iova: u64,
        raw_paddr: u64,
        len: usize,
    ) -> Result<DmaMapping, SysError> {
        if pool.classify_paddr(raw_paddr) == MemoryClass::Sensitive {
            self.blocked_dma_attempts += 1;
            return Err(SysError::PermDenied);
        }
        let mapping = DmaMapping { domain_id, iova, paddr: raw_paddr, len };
        self.dma_table.insert((domain_id, iova), mapping);
        Ok(mapping)
    }

    /// Grant an insensitive peripheral MMIO region to a driver domain.
    pub fn grant_mmio(&mut self, domain_id: u32, base: u64, len: usize) -> Result<MmioRegion, SysError> {
        if Self::is_sensitive_mmio(base, len) {
            self.blocked_mmio_attempts += 1;
            return Err(SysError::PermDenied);
        }
        let reg = MmioRegion { domain_id, base, len };
        self.mmio_table.insert((domain_id, base), reg);
        Ok(reg)
    }

    /// Revoke all DMA and MMIO mappings when a driver domain crashes or is restarted.
    pub fn revoke_domain(&mut self, domain_id: u32) -> usize {
        let before = self.dma_table.len() + self.mmio_table.len();
        self.dma_table.retain(|&(d, _), _| d != domain_id);
        self.mmio_table.retain(|&(d, _), _| d != domain_id);
        before - (self.dma_table.len() + self.mmio_table.len())
    }

    pub fn active_dma_count(&self) -> usize {
        self.dma_table.len()
    }
}
