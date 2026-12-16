#![no_std]
#![forbid(unsafe_code)]

//! # `oxnb-proto` — 0xNB-OS Fixed-Layout Binary Protocols & Cryptographic Primitives
//!
//! Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` definitions for all 5 core
//! binary protocols plus `0xNB-Aegis` security primitives:
//! 1. `0xNB-CAP`   — 64-bit generational capability handles with subset-only rights
//! 2. `0xNB-IPC`   — Cache-line-isolated 64-byte zero-copy shared-ring frames
//! 3. `0xNB-DDI`   — Universal 2-Tier Driver & Legacy C-Shim manifest/binding protocol
//! 4. `0xNB-Vista` — Zero-copy capability-gated GUI & display compositor protocol
//! 5. `0xNB-SYS`   — Syscall numbers, `Semisolate` Try/Rollback, `TreeSLS` Checkpoints
//! 6. `crypto`     — IEEE CRC32C, FIPS 180-4 SHA-256, and fixed-point Shannon entropy

pub mod cap;
pub mod crypto;
pub mod ddi;
pub mod ipc;
pub mod sys;
pub mod vista;

pub const OXNB_PROTO_VERSION: u16 = 1;
pub const PAGE_SIZE: usize = 4096;
pub const PAGE_SHIFT: usize = 12;
pub const USER_ADDR_MAX: u64 = 0x0000_7FFF_FFFF_F000;
