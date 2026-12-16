//! Module 6: `sched_smp` — Per-Core EEVDF (Earliest Eligible Virtual Deadline First)
//! Preemptive Scheduler + Work-Stealing + Sanitized Ring-3 `UserContext`.

use alloc::vec::Vec;

/// Privileged x86_64 RFLAGS bits that Ring-3 user code MUST NEVER modify:
/// Bit 9 (IF - interrupt flag), Bits 12..13 (IOPL), Bit 17 (VM), Bit 19..20 (VIF/VIP).
const RFLAGS_PRIVILEGED_MASK: u64 = (1 << 9) | (3 << 12) | (1 << 17) | (3 << 19);
const RFLAGS_USER_FIXED: u64 = (1 << 1) | (1 << 9); // Reserved bit 1 + IF=1 enforced by kernel

/// Sanitized Ring-3 CPU register frame (OSTD-style invariant: cannot tamper with kernel RFLAGS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserContext {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub rax: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
}

impl UserContext {
    pub fn new(rip: u64, rsp: u64, requested_rflags: u64) -> Self {
        // Strip privileged bits and enforce safe Ring-3 interrupts-enabled bit.
        let safe_rflags = (requested_rflags & !RFLAGS_PRIVILEGED_MASK) | RFLAGS_USER_FIXED;
        Self {
            rip,
            rsp,
            rflags: safe_rflags,
            rax: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
        }
    }

    pub fn is_sanitized(&self) -> bool {
        // IOPL must be 0 and IF must be 1 for Ring-3 tasks
        ((self.rflags >> 12) & 3) == 0 && ((self.rflags >> 9) & 1) == 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedTask {
    pub tid: u32,
    pub domain_id: u32,
    pub weight: u64,
    pub vruntime: u64,
    pub vdeadline: u64,
    pub slice_ns: u64,
    pub ctx: UserContext,
}

#[derive(Debug, Clone)]
struct CoreRunQueue {
    tasks: Vec<SchedTask>,
    min_vruntime: u64,
}

impl CoreRunQueue {
    fn new() -> Self {
        Self {
            tasks: Vec::new(),
            min_vruntime: 0,
        }
    }
}

/// Multi-core EEVDF scheduler with work-stealing.
pub struct EevdfScheduler {
    cores: Vec<CoreRunQueue>,
    pub context_switches: u64,
    pub work_steals: u64,
}

impl EevdfScheduler {
    pub fn new(num_cores: usize) -> Self {
        let ncores = num_cores.max(1);
        let mut cores = Vec::with_capacity(ncores);
        for _ in 0..ncores {
            cores.push(CoreRunQueue::new());
        }
        Self {
            cores,
            context_switches: 0,
            work_steals: 0,
        }
    }

    pub fn enqueue(&mut self, core_id: usize, mut task: SchedTask) {
        let n = self.cores.len();
        let q = &mut self.cores[core_id % n];
        if task.vruntime < q.min_vruntime {
            task.vruntime = q.min_vruntime;
        }
        let weight = task.weight.max(1);
        task.vdeadline = task.vruntime.saturating_add(task.slice_ns.saturating_mul(1024) / weight);
        q.tasks.push(task);
    }

    /// Pick earliest virtual deadline eligible task on `core_id`, stealing from busiest core if empty.
    pub fn schedule_next(&mut self, core_id: usize, delta_ns: u64) -> Option<SchedTask> {
        let cid = core_id % self.cores.len();
        if self.cores[cid].tasks.is_empty() {
            // Work-stealing from the busiest peer core
            let mut donor = None;
            let mut best_len = 1usize;
            for (i, q) in self.cores.iter().enumerate() {
                if i != cid && q.tasks.len() > best_len {
                    best_len = q.tasks.len();
                    donor = Some(i);
                }
            }
            if let Some(d) = donor {
                if let Some(stolen) = self.cores[d].tasks.pop() {
                    self.cores[cid].tasks.push(stolen);
                    self.work_steals += 1;
                }
            }
        }

        let q = &mut self.cores[cid];
        if q.tasks.is_empty() {
            return None;
        }
        let mut best_idx = 0;
        for i in 1..q.tasks.len() {
            if q.tasks[i].vdeadline < q.tasks[best_idx].vdeadline {
                best_idx = i;
            }
        }
        let mut task = q.tasks.swap_remove(best_idx);
        let weight = task.weight.max(1);
        task.vruntime = task.vruntime.saturating_add(delta_ns.saturating_mul(1024) / weight);
        task.vdeadline = task.vruntime.saturating_add(task.slice_ns.saturating_mul(1024) / weight);
        q.min_vruntime = q.min_vruntime.max(task.vruntime);
        q.tasks.push(task);
        self.context_switches += 1;
        Some(task)
    }

    pub fn total_tasks(&self) -> usize {
        self.cores.iter().map(|c| c.tasks.len()).sum()
    }
}
