//! Protocol 2: `0xNB-IPC` — Zero-Copy Lock-Free Shared-Ring Protocol.
//!
//! Fixed 64-byte message frame (`#[repr(C, align(64))]`) with inline 32-byte fast path
//! and zero-copy shared `UFrame` offset + capability transfer slot.

use crate::OXNB_PROTO_VERSION;

pub const IPC_MAGIC: u32 = 0x4E42_4950; // "NBIP"
pub const IPC_FLAG_INLINE: u32 = 1 << 0;
pub const IPC_FLAG_SHM_REF: u32 = 1 << 1;
pub const IPC_FLAG_CAP_XFER: u32 = 1 << 2;
pub const IPC_FLAG_URGENT: u32 = 1 << 3;

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcFrame {
    pub magic: u32,
    pub version: u16,
    pub opcode: u16,
    pub flags: u32,
    pub sender_domain: u32,
    pub inline_len: u16,
    pub cap_count: u16,
    pub fence_seq: u32,
    pub shm_offset: u64,
    pub payload: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<IpcFrame>() == 64);

impl IpcFrame {
    pub const fn new_inline(sender_domain: u32, opcode: u16, fence_seq: u32, data: &[u8]) -> Self {
        let mut payload = [0u8; 32];
        let len = if data.len() > 32 { 32 } else { data.len() };
        let mut i = 0;
        while i < len {
            payload[i] = data[i];
            i += 1;
        }
        Self {
            magic: IPC_MAGIC,
            version: OXNB_PROTO_VERSION,
            opcode,
            flags: IPC_FLAG_INLINE,
            sender_domain,
            inline_len: len as u16,
            cap_count: 0,
            fence_seq,
            shm_offset: 0,
            payload,
        }
    }

    pub const fn new_shm_ref(
        sender_domain: u32,
        opcode: u16,
        fence_seq: u32,
        shm_offset: u64,
        shm_len: u32,
        cap_handle: u64,
    ) -> Self {
        let mut payload = [0u8; 32];
        let cap_bytes = cap_handle.to_le_bytes();
        let len_bytes = shm_len.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            payload[i] = cap_bytes[i];
            i += 1;
        }
        let mut j = 0;
        while j < 4 {
            payload[8 + j] = len_bytes[j];
            j += 1;
        }
        Self {
            magic: IPC_MAGIC,
            version: OXNB_PROTO_VERSION,
            opcode,
            flags: IPC_FLAG_SHM_REF | IPC_FLAG_CAP_XFER,
            sender_domain,
            inline_len: 12,
            cap_count: 1,
            fence_seq,
            shm_offset,
            payload,
        }
    }

    pub const fn is_valid(&self) -> bool {
        self.magic == IPC_MAGIC && self.version == OXNB_PROTO_VERSION && self.inline_len <= 32
    }
}
