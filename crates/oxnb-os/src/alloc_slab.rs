//! Module 5: `alloc_slab` — Per-CPU Size-Class Slab Allocator + OOM Emergency Reserve.

use alloc::vec;
use alloc::vec::Vec;
use oxnb_proto::sys::SysError;

pub const SLAB_CLASSES: [usize; 9] = [16, 32, 64, 128, 256, 512, 1024, 2048, 4096];

#[derive(Debug, Clone)]
pub struct CpuSlabCache {
    pub cpu_id: usize,
    pub live_objects: [u64; 9],
    pub total_allocs: u64,
    pub total_frees: u64,
    pub live_bytes: usize,
}

impl CpuSlabCache {
    pub fn new(cpu_id: usize) -> Self {
        Self {
            cpu_id,
            live_objects: [0; 9],
            total_allocs: 0,
            total_frees: 0,
            live_bytes: 0,
        }
    }

    pub fn class_for(size: usize) -> Option<usize> {
        SLAB_CLASSES.iter().position(|&c| size <= c)
    }
}

pub struct PerCpuSlabPool {
    caches: Vec<CpuSlabCache>,
    max_bytes: usize,
    emergency_reserve_bytes: usize,
}

impl PerCpuSlabPool {
    pub fn new(num_cpus: usize) -> Self {
        let mut caches = Vec::with_capacity(num_cpus);
        for i in 0..num_cpus {
            caches.push(CpuSlabCache::new(i));
        }
        Self {
            caches,
            max_bytes: 16 * 1024 * 1024,
            emergency_reserve_bytes: 64 * 1024,
        }
    }

    pub fn total_live_bytes(&self) -> usize {
        self.caches.iter().map(|c| c.live_bytes).sum()
    }

    pub fn alloc_on_cpu(&mut self, cpu_id: usize, size: usize, emergency: bool) -> Result<Vec<u8>, SysError> {
        let class_idx = CpuSlabCache::class_for(size).ok_or(SysError::Invalid)?;
        let class_size = SLAB_CLASSES[class_idx];
        let limit = if emergency {
            self.max_bytes
        } else {
            self.max_bytes.saturating_sub(self.emergency_reserve_bytes)
        };
        if self.total_live_bytes().saturating_add(class_size) > limit {
            return Err(SysError::NoMem);
        }
        let n = self.caches.len();
        let cache = self.caches.get_mut(cpu_id % n).ok_or(SysError::Invalid)?;
        cache.live_objects[class_idx] += 1;
        cache.total_allocs += 1;
        cache.live_bytes += class_size;
        Ok(vec![0u8; class_size])
    }

    pub fn free_on_cpu(&mut self, cpu_id: usize, mut buf: Vec<u8>) -> Result<(), SysError> {
        let class_idx = CpuSlabCache::class_for(buf.len()).ok_or(SysError::Invalid)?;
        let class_size = SLAB_CLASSES[class_idx];
        buf.fill(0); // Scrub before return
        let n = self.caches.len();
        let cache = self.caches.get_mut(cpu_id % n).ok_or(SysError::Invalid)?;
        cache.live_objects[class_idx] = cache.live_objects[class_idx].saturating_sub(1);
        cache.total_frees += 1;
        cache.live_bytes = cache.live_bytes.saturating_sub(class_size);
        Ok(())
    }
}
