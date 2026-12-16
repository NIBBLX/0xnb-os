#![no_std]

//! # `oxnb-tcb` — 0xNB-OS Minimal Trusted Computing Base (<10% of Codebase)
//!
//! This is the **only** crate in `0xNB-OS` permitted to contain `unsafe` code.
//! It encapsulates all sensitive hardware/memory resources behind sound, safe Rust APIs:
//! - Module 1 (`boot_arch`): x86_64 ports, Serial COM1, VGA, QEMU exit, CPU security flags
//! - Module 2 (`phys_cap`): Sensitive vs. Insensitive `UFrame` (zero-on-alloc) & `CapTable`
//! - Module 3 (`corten_mmu`): Single-level transactional PT (`CortenMM`) + strict `W^X`
//! - Module 4 (`iommu_io`): Default-Deny IOMMU DMA guard + Sensitive/Insensitive MMIO/PIO

extern crate alloc;

pub mod boot_arch;
pub mod corten_mmu;
pub mod iommu_io;
pub mod phys_cap;
