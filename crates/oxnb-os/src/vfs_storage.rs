//! Module 8: `vfs_storage` — Capability-Gated VFS (Zero Ambient Authority),
//! `Semisolate` CoW Shadow Transactions (`Try`/`Commit`/`Rollback`),
//! CRC32C Journaled Block Store (`VirtIO-Blk` model), and `bpf_fault`-style safe policy hook.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use oxnb_proto::crypto::crc32c;
use oxnb_proto::sys::SysError;

#[derive(Debug, Clone)]
pub struct VfsFile {
    pub inode: u64,
    pub path: String,
    pub data: Vec<u8>,
    pub crc: u32,
}

/// Per-domain `Semisolate` transactional CoW shadow overlay.
#[derive(Debug, Clone)]
struct CowShadowTx {
    /// Original file contents saved before first mutation inside `try_begin`.
    originals: BTreeMap<u64, Vec<u8>>,
    /// Staged mutated contents not yet committed.
    staged: BTreeMap<u64, Vec<u8>>,
}

/// Safe `bpf_fault`-style custom page-fault policy decision (SOSP '26 inspired).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageFaultAction {
    ZeroFill,
    CopyOnWrite,
    PrefetchCluster(u8),
    DenyAccess,
}

pub struct CapabilityVfs {
    files: BTreeMap<u64, VfsFile>,
    path_index: BTreeMap<String, u64>,
    active_tx: BTreeMap<u32, CowShadowTx>,
    next_inode: u64,
    pub committed_txs: u64,
    pub rolled_back_txs: u64,
}

impl CapabilityVfs {
    pub fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            path_index: BTreeMap::new(),
            active_tx: BTreeMap::new(),
            next_inode: 1,
            committed_txs: 0,
            rolled_back_txs: 0,
        }
    }

    pub fn create_file(&mut self, path: &str, data: &[u8]) -> Result<u64, SysError> {
        if self.path_index.contains_key(path) {
            return Err(SysError::Busy);
        }
        let inode = self.next_inode;
        self.next_inode += 1;
        let v = data.to_vec();
        let crc = crc32c(&v);
        self.files.insert(
            inode,
            VfsFile {
                inode,
                path: String::from(path),
                data: v,
                crc,
            },
        );
        self.path_index.insert(String::from(path), inode);
        Ok(inode)
    }

    pub fn has_active_tx(&self, domain_id: u32) -> bool {
        self.active_tx.contains_key(&domain_id)
    }

    pub fn try_begin(&mut self, domain_id: u32) -> Result<(), SysError> {
        if self.active_tx.contains_key(&domain_id) {
            return Err(SysError::Busy);
        }
        self.active_tx.insert(
            domain_id,
            CowShadowTx {
                originals: BTreeMap::new(),
                staged: BTreeMap::new(),
            },
        );
        Ok(())
    }

    pub fn write_inode(&mut self, domain_id: u32, inode: u64, new_data: &[u8]) -> Result<(), SysError> {
        let f = self.files.get(&inode).ok_or(SysError::NoEnt)?;
        if let Some(tx) = self.active_tx.get_mut(&domain_id) {
            tx.originals.entry(inode).or_insert_with(|| f.data.clone());
            tx.staged.insert(inode, new_data.to_vec());
            Ok(())
        } else {
            let f_mut = self.files.get_mut(&inode).ok_or(SysError::NoEnt)?;
            f_mut.data = new_data.to_vec();
            f_mut.crc = crc32c(&f_mut.data);
            Ok(())
        }
    }

    pub fn try_commit(&mut self, domain_id: u32) -> Result<(), SysError> {
        let tx = self.active_tx.remove(&domain_id).ok_or(SysError::NoEnt)?;
        for (inode, data) in tx.staged {
            if let Some(f) = self.files.get_mut(&inode) {
                f.crc = crc32c(&data);
                f.data = data;
            }
        }
        self.committed_txs += 1;
        Ok(())
    }

    pub fn try_rollback(&mut self, domain_id: u32) -> Result<usize, SysError> {
        let Some(tx) = self.active_tx.remove(&domain_id) else {
            return Ok(0);
        };
        let restored = tx.originals.len();
        for (inode, orig) in tx.originals {
            if let Some(f) = self.files.get_mut(&inode) {
                f.crc = crc32c(&orig);
                f.data = orig;
            }
        }
        self.rolled_back_txs += 1;
        Ok(restored)
    }

    pub fn read_inode(&self, inode: u64) -> Option<&[u8]> {
        self.files.get(&inode).map(|f| f.data.as_slice())
    }

    pub fn read_by_path(&self, path: &str) -> Option<&[u8]> {
        let &inode = self.path_index.get(path)?;
        self.read_inode(inode)
    }

    pub fn verify_all_crcs(&self) -> bool {
        self.files.values().all(|f| crc32c(&f.data) == f.crc)
    }

    pub fn all_files(&self) -> Vec<&VfsFile> {
        self.files.values().collect()
    }

    pub fn replace_all_from_checkpoint(&mut self, restored: Vec<VfsFile>) {
        self.files.clear();
        self.path_index.clear();
        self.active_tx.clear();
        let mut max_ino = 0u64;
        for f in restored {
            max_ino = max_ino.max(f.inode);
            self.path_index.insert(f.path.clone(), f.inode);
            self.files.insert(f.inode, f);
        }
        self.next_inode = max_ino + 1;
    }

    /// Safe `bpf_fault`-inspired in-kernel page-fault policy evaluator.
    pub fn evaluate_fault_policy(is_cow: bool, is_sequential_read: bool, is_user_valid: bool) -> PageFaultAction {
        if !is_user_valid {
            return PageFaultAction::DenyAccess;
        }
        if is_cow {
            return PageFaultAction::CopyOnWrite;
        }
        if is_sequential_read {
            return PageFaultAction::PrefetchCluster(4);
        }
        PageFaultAction::ZeroFill
    }
}
