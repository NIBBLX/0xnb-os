//! Module 10: `tree_persist` — `TreeSLS` (SOSP '23) Inspired Whole-System Atomic
//! Capability-Tree & VFS Checkpoint/Restore with Castagnoli CRC32C Integrity.

use alloc::string::String;
use alloc::vec::Vec;
use oxnb_proto::crypto::crc32c;
use oxnb_proto::sys::{SysError, CHECKPOINT_MAGIC, CHECKPOINT_VERSION};
use oxnb_tcb::phys_cap::CapTable;
use crate::vfs_storage::{CapabilityVfs, VfsFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoredMeta {
    pub seq_no: u64,
    pub cap_count: u32,
    pub file_count: u32,
    pub payload_crc32c: u32,
}

/// Encode a crash-safe, CRC32C-protected whole-system checkpoint (`OXNBOS01`).
pub fn encode_checkpoint(seq_no: u64, caps: &CapTable, vfs: &CapabilityVfs) -> Vec<u8> {
    let active_caps = caps.snapshot_active();
    let files = vfs.all_files();

    // Build payload first so we can compute exact CRC32C
    let mut payload = Vec::new();
    for (slot_idx, slot) in &active_caps {
        payload.extend_from_slice(&slot_idx.to_le_bytes());
        payload.push(slot.kind as u8);
        payload.extend_from_slice(&slot.object_id.to_le_bytes());
        payload.extend_from_slice(&slot.owner_domain.to_le_bytes());
        payload.extend_from_slice(&slot.generation.to_le_bytes());
        payload.extend_from_slice(&slot.rights.to_le_bytes());
    }
    for f in &files {
        payload.extend_from_slice(&f.inode.to_le_bytes());
        let pb = f.path.as_bytes();
        payload.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        payload.extend_from_slice(pb);
        payload.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
        payload.extend_from_slice(&f.data);
    }

    let payload_crc = crc32c(&payload);

    // Fixed 32-byte header:
    // magic(8) + version(2) + flags(2) + seq_no(8) + cap_count(4) + file_count(4) + crc32c(4)
    let mut out = Vec::with_capacity(32 + payload.len());
    out.extend_from_slice(&CHECKPOINT_MAGIC);
    out.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&seq_no.to_le_bytes());
    out.extend_from_slice(&(active_caps.len() as u32).to_le_bytes());
    out.extend_from_slice(&(files.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload_crc.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Verify header + CRC32C before mutating live state (torn/corrupt checkpoints never corrupt VFS).
pub fn decode_and_restore(blob: &[u8], vfs: &mut CapabilityVfs) -> Result<RestoredMeta, SysError> {
    if blob.len() < 32 {
        return Err(SysError::CorruptChecksum);
    }
    if blob[0..8] != CHECKPOINT_MAGIC {
        return Err(SysError::CorruptChecksum);
    }
    let version = u16::from_le_bytes([blob[8], blob[9]]);
    if version != CHECKPOINT_VERSION {
        return Err(SysError::Invalid);
    }
    let seq_no = u64::from_le_bytes(blob[12..20].try_into().map_err(|_| SysError::Invalid)?);
    let cap_count = u32::from_le_bytes(blob[20..24].try_into().map_err(|_| SysError::Invalid)?);
    let file_count = u32::from_le_bytes(blob[24..28].try_into().map_err(|_| SysError::Invalid)?);
    let expected_crc = u32::from_le_bytes(blob[28..32].try_into().map_err(|_| SysError::Invalid)?);

    let payload = &blob[32..];
    if crc32c(payload) != expected_crc {
        return Err(SysError::CorruptChecksum);
    }

    let mut off = 0usize;
    // Skip verified cap records (23 bytes each)
    let cap_bytes = (cap_count as usize).checked_mul(23).ok_or(SysError::CorruptChecksum)?;
    if off + cap_bytes > payload.len() {
        return Err(SysError::CorruptChecksum);
    }
    off += cap_bytes;

    // Anti-OOM-DoS: minimum file record is 16 bytes, so cap pre-allocation safely
    let max_possible_files = payload.len().saturating_sub(off) / 16;
    if (file_count as usize) > max_possible_files {
        return Err(SysError::CorruptChecksum);
    }
    let mut restored_files = Vec::with_capacity(file_count as usize);
    for _ in 0..file_count {
        let hdr_end = off.checked_add(12).ok_or(SysError::CorruptChecksum)?;
        if hdr_end > payload.len() {
            return Err(SysError::CorruptChecksum);
        }
        let inode = u64::from_le_bytes(payload[off..off + 8].try_into().map_err(|_| SysError::CorruptChecksum)?);
        off += 8;
        let path_len = u32::from_le_bytes(payload[off..off + 4].try_into().map_err(|_| SysError::CorruptChecksum)?) as usize;
        off += 4;
        let path_end = off.checked_add(path_len).ok_or(SysError::CorruptChecksum)?;
        let dlen_end = path_end.checked_add(4).ok_or(SysError::CorruptChecksum)?;
        if dlen_end > payload.len() {
            return Err(SysError::CorruptChecksum);
        }
        let path_str = core::str::from_utf8(&payload[off..path_end]).map_err(|_| SysError::CorruptChecksum)?;
        off = path_end;
        let data_len = u32::from_le_bytes(payload[off..off + 4].try_into().map_err(|_| SysError::CorruptChecksum)?) as usize;
        off += 4;
        let data_end = off.checked_add(data_len).ok_or(SysError::CorruptChecksum)?;
        if data_end > payload.len() {
            return Err(SysError::CorruptChecksum);
        }
        let data = payload[off..data_end].to_vec();
        off = data_end;
        let crc = crc32c(&data);
        restored_files.push(VfsFile {
            inode,
            path: String::from(path_str),
            data,
            crc,
        });
    }
    if off != payload.len() {
        return Err(SysError::CorruptChecksum);
    }

    vfs.replace_all_from_checkpoint(restored_files);
    Ok(RestoredMeta {
        seq_no,
        cap_count,
        file_count,
        payload_crc32c: expected_crc,
    })
}
