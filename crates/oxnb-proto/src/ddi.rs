//! Protocol 3: `0xNB-DDI` — Universal 2-Tier Driver & Legacy C-Shim Protocol.
//!
//! Tier 1 (`SafeKernel`): `#![forbid(unsafe_code)]` Rust drivers inside isolated Fault Domains.
//! Tier 2 (`Ring3Shim`): Legacy C/Linux drivers in Ring-3 processes with Default-Deny IOMMU.

pub const DDI_MAGIC: u32 = 0x4E42_4444; // "NBDD"
pub const DDI_VERSION: u16 = 1;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverTier {
    SafeKernel = 1,
    Ring3Shim = 2,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceClass {
    Storage = 1,
    Network = 2,
    Display = 3,
    Audio = 4,
    Input = 5,
    Custom = 255,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriverManifest {
    pub magic: u32,
    pub version: u16,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class_code: u8,
    pub tier: u8,
    pub bar_mask: u32,
    pub dma_max_bytes: u64,
    pub watchdog_budget_ms: u32,
    pub requested_rights: u16,
    pub reserved: u16,
}

impl DriverManifest {
    pub const fn is_valid(&self) -> bool {
        self.magic == DDI_MAGIC
            && self.version == DDI_VERSION
            && (self.tier == DriverTier::SafeKernel as u8
                || self.tier == DriverTier::Ring3Shim as u8)
            && self.watchdog_budget_ms > 0
    }
}
