//! Protocol 5: `0xNB-SYS` — Native Capability Syscalls, `Semisolate` Rollback,
//! `TreeSLS` Checkpoint Header, and POSIX-Compat Syscall Numbers.

pub const CHECKPOINT_MAGIC: [u8; 8] = *b"OXNBOS01";
pub const CHECKPOINT_VERSION: u16 = 1;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallNum {
    // Native 0xNB-Sys
    CapGrant = 1,
    CapRevoke = 2,
    IpcSend = 3,
    IpcRecv = 4,
    TryBegin = 10,
    TryCommit = 11,
    TryRollback = 12,
    CheckpointCreate = 20,
    CheckpointRestore = 21,
    AegisStatus = 30,
    // POSIX / Linux-Compat
    PosixRead = 100,
    PosixWrite = 101,
    PosixOpen = 102,
    PosixClose = 103,
    PosixMmap = 104,
    PosixMunmap = 105,
    PosixYield = 106,
    PosixExit = 107,
}

#[repr(i64)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysError {
    Ok = 0,
    PermDenied = -1,
    NoEnt = -2,
    BadCap = -9,
    NoMem = -12,
    Fault = -14,
    Busy = -16,
    Invalid = -22,
    WxViolation = -30,
    AegisFrozen = -40,
    TxConflict = -41,
    CorruptChecksum = -42,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointHeader {
    pub magic: [u8; 8],
    pub version: u16,
    pub flags: u16,
    pub seq_no: u64,
    pub cap_count: u32,
    pub page_count: u32,
    pub file_count: u32,
    pub payload_crc32c: u32,
}
