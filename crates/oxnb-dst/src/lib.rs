#![forbid(unsafe_code)]

//! # `oxnb-dst` — 64-bit Seed Deterministic Kernel Simulator & Full 11-Module Verification Suite
//!
//! Proves 100% deterministic bug replay from any 64-bit seed across:
//! - Concurrent `CortenMM` mappings, `W^X` attacks, and `CoW` page faults
//! - `0xNB-CAP` generational revocation & privilege-escalation attempts
//! - `0xNB-DDI` driver crashes, watchdog starvation, and IOMMU BYOVD attacks
//! - `0xNB-Vista` zero-copy commits, keylogger snooping, and screen-capture blocks
//! - `0xNB-Aegis` simulated ransomware bursts -> auto-FREEZE -> 100% CoW rollback
//! - `TreeSLS` whole-system checkpoints & torn-snapshot corruption rejection

use oxnb_os::ipc_net::ZeroCopyIpcRing;
use oxnb_os::sched_smp::{SchedTask, UserContext};
use oxnb_os::OxnbKernel;
use oxnb_proto::crypto::crc32c;
use oxnb_proto::ipc::IpcFrame;
use oxnb_tcb::corten_mmu::PagePerms;

/// Deterministic xorshift64* PRNG driven by a single 64-bit seed.
#[derive(Debug, Clone)]
pub struct DstRng {
    state: u64,
}

impl DstRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn fill_high_entropy(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&v[..take]);
        }
        out
    }
}

/// Run a full deterministic simulation for `steps` ticks under `seed`, returning a
/// 32-bit state digest that MUST match bit-for-bit across repeated replays of the same seed.
pub fn run_deterministic_sim(seed: u64, steps: u64) -> u32 {
    let mut rng = DstRng::new(seed);
    let mut os = OxnbKernel::boot_new(4, 256);

    let d_app = os.domains.spawn_domain("app_worker", 500);
    let d_drv = os.domains.spawn_domain("legacy_pci_drv", 200);
    let d_mal = os.domains.spawn_domain("rogue_ransomware", 500);

    let f1 = os.create_file_with_cap(d_app, "/home/report.txt", b"Important report data").unwrap();
    let f2 = os.create_file_with_cap(d_mal, "/docs/tax1.txt", b"Original tax record 1").unwrap();
    let f3 = os.create_file_with_cap(d_mal, "/docs/tax2.txt", b"Original tax record 2").unwrap();
    let f4 = os.create_file_with_cap(d_mal, "/docs/tax3.txt", b"Original tax record 3").unwrap();

    let mut ring = ZeroCopyIpcRing::new(16);
    let mut trace_acc: Vec<u8> = Vec::new();

    for tick in 1..=steps {
        let action = rng.next_u64() % 6;
        match action {
            0 => {
                // CortenMM map + W^X attack + unmap
                let vaddr = 0x1000_0000 + ((rng.next_u64() % 16) * 4096);
                let _ = os.mmu.map_page(vaddr, 0x0020_0000, PagePerms::rwx_illegal());
                if let Ok(uf) = os.phys_pool.alloc_uframe(false) {
                    if os.mmu.map_page(vaddr, uf.paddr, PagePerms::rw_user()).is_ok() {
                        let _ = os.mmu.unmap_page(vaddr);
                    }
                    let _ = os.phys_pool.free_uframe(uf);
                }
            }
            1 => {
                // Zero-copy IPC frame push/pop
                let frame = IpcFrame::new_inline(d_app, 0x01, tick as u32, &tick.to_le_bytes());
                let _ = ring.push(frame);
                if let Some(popped) = ring.pop() {
                    trace_acc.extend_from_slice(&popped.fence_seq.to_le_bytes());
                }
            }
            2 => {
                // Benign low-entropy write by app_worker
                let msg = format!("clean update tick={}", tick);
                if os.secure_write_file(d_app, f1, msg.as_bytes(), tick).is_ok() {
                    let _ = os.commit_domain_writes(d_app);
                }
            }
            3 => {
                // Fault injection: legacy driver crash & automatic recovery
                let _ = os.fault_and_recover_domain(d_drv);
            }
            4 => {
                // Rogue ransomware burst attempt (should trigger Aegis freeze + rollback)
                let enc1 = rng.fill_high_entropy(512);
                let enc2 = rng.fill_high_entropy(512);
                let enc3 = rng.fill_high_entropy(512);
                let _ = os.secure_write_file(d_mal, f2, &enc1, tick);
                let _ = os.secure_write_file(d_mal, f3, &enc2, tick + 1);
                let _ = os.secure_write_file(d_mal, f4, &enc3, tick + 2);
            }
            _ => {
                // EEVDF schedule tick
                if os.sched.total_tasks() < 4 {
                    os.sched.enqueue(
                        (tick as usize) % 4,
                        SchedTask {
                            tid: tick as u32,
                            domain_id: d_app,
                            weight: 1024,
                            vruntime: 0,
                            vdeadline: 0,
                            slice_ns: 1_000_000,
                            ctx: UserContext::new(0x400000, 0x7FFF_0000, 0x3200),
                        },
                    );
                }
                let _ = os.sched.schedule_next((tick as usize) % 4, 250_000);
            }
        }
    }

    // Verify all VFS CRCs remain intact after fault injection & ransomware bursts
    assert!(os.vfs.verify_all_crcs());
    // Verify ransomware target files were NEVER corrupted (either untouched or rolled back)
    assert_eq!(os.vfs.read_by_path("/docs/tax1.txt").unwrap(), b"Original tax record 1");
    assert_eq!(os.vfs.read_by_path("/docs/tax2.txt").unwrap(), b"Original tax record 2");
    assert_eq!(os.vfs.read_by_path("/docs/tax3.txt").unwrap(), b"Original tax record 3");

    trace_acc.extend_from_slice(&os.mmu.wx_blocks.to_le_bytes());
    trace_acc.extend_from_slice(&os.aegis.ransomware_freezes.to_le_bytes());
    trace_acc.extend_from_slice(&os.sched.context_switches.to_le_bytes());
    trace_acc.extend_from_slice(&os.vfs.committed_txs.to_le_bytes());
    crc32c(&trace_acc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxnb_os::vfs_storage::PageFaultAction;
    use oxnb_proto::cap::{
        CapKind, RIGHT_DMA, RIGHT_GRANT, RIGHT_IRQ, RIGHT_NET, RIGHT_READ, RIGHT_REVOKE,
        RIGHT_SCREEN, RIGHT_WRITE,
    };
    use oxnb_proto::crypto::{sha256, shannon_entropy_milli};
    use oxnb_proto::ddi::{DeviceClass, DriverManifest, DriverTier, DDI_MAGIC, DDI_VERSION};
    use oxnb_proto::sys::SysError;
    use oxnb_proto::vista::{InputKind, PixelFormat, VistaCommitMsg, VistaDamageRect, VistaInputEvent};
    use oxnb_tcb::corten_mmu::validate_user_range;
    use oxnb_tcb::iommu_io::{IommuGuard, LAPIC_MMIO_BASE};
    use oxnb_tcb::phys_cap::MemoryClass;

    #[test]
    fn test_01_phys_cap_zero_on_alloc_and_generational_revocation() {
        let mut os = OxnbKernel::boot_new(2, 64);
        // Sensitive kernel frames are strictly separated from insensitive UFrames
        assert_eq!(os.phys_pool.classify_paddr(0x0010_0000), MemoryClass::Sensitive);
        let uf = os.phys_pool.alloc_uframe(false).unwrap();
        assert_eq!(os.phys_pool.classify_paddr(uf.paddr), MemoryClass::Insensitive);
        assert!(uf.bytes.iter().all(|&b| b == 0), "UFrame must be zero-scrubbed");

        let cap = os
            .caps
            .mint(1, CapKind::UntypedFrame, uf.paddr, RIGHT_READ | RIGHT_GRANT | RIGHT_REVOKE)
            .unwrap();
        // Subset-only delegation: cannot escalate to RIGHT_WRITE
        let delegated = os.caps.grant(cap, 2, RIGHT_READ | RIGHT_WRITE).unwrap();
        assert!(os.caps.lookup(delegated, RIGHT_READ).is_ok());
        assert_eq!(os.caps.lookup(delegated, RIGHT_WRITE), Err(SysError::PermDenied));

        // Revoking bumps generation -> stale handle fails immediately
        os.caps.revoke(cap).unwrap();
        assert_eq!(os.caps.lookup(cap, RIGHT_READ), Err(SysError::BadCap));
    }

    #[test]
    fn test_02_corten_mmu_wx_cow_and_canonical_bounds() {
        let mut os = OxnbKernel::boot_new(2, 64);
        let uf1 = os.phys_pool.alloc_uframe(false).unwrap();
        let uf2 = os.phys_pool.alloc_uframe(false).unwrap();

        // Illegal RWX mapping MUST be rejected with WxViolation
        assert_eq!(
            os.mmu.map_page(0x0040_0000, uf1.paddr, PagePerms::rwx_illegal()),
            Err(SysError::WxViolation)
        );
        assert_eq!(os.mmu.wx_blocks, 1);

        // Canonical overflow / kernel address from user MUST be rejected
        assert_eq!(validate_user_range(0xFFFF_8000_0000_0000, 4096), Err(SysError::Fault));
        assert_eq!(validate_user_range(u64::MAX - 10, 100), Err(SysError::Fault));

        // Valid RW user mapping + CoW fault resolution
        os.mmu.map_page(0x0040_0000, uf1.paddr, PagePerms::rw_user()).unwrap();
        assert_eq!(os.mmu.mark_all_cow(), 1);
        let old_paddr = os.mmu.resolve_cow_fault(0x0040_0000, uf2.paddr).unwrap();
        assert_eq!(old_paddr, uf1.paddr);
        assert_eq!(os.mmu.translate(0x0040_0000).unwrap().paddr, uf2.paddr);
        assert!(os.mmu.tlb_shootdowns >= 2);
    }

    #[test]
    fn test_03_iommu_blocks_byovd_and_sensitive_mmio() {
        let mut os = OxnbKernel::boot_new(2, 64);
        let drv = os.domains.spawn_domain("legacy_c_nic", 100);

        // BYOVD attempt: driver tries to DMA into Sensitive kernel physical memory -> BLOCKED
        assert_eq!(
            os.iommu.try_map_raw_dma(&os.phys_pool, drv, 0x1000, 0x0010_0000, 4096),
            Err(SysError::PermDenied)
        );
        // Rogue MMIO attempt: driver tries to map Local APIC -> BLOCKED
        assert_eq!(os.iommu.grant_mmio(drv, LAPIC_MMIO_BASE, 4096), Err(SysError::PermDenied));
        assert!(IommuGuard::is_sensitive_port(0x70)); // CMOS/RTC blocked

        // Legitimate insensitive UFrame DMA + peripheral BAR succeeds
        let uf = os.phys_pool.alloc_uframe(false).unwrap();
        assert!(os.iommu.map_dma_uframe(&os.phys_pool, drv, 0x2000, &uf).is_ok());
        assert!(os.iommu.grant_mmio(drv, 0xE000_0000, 4096).is_ok());
        assert_eq!(os.iommu.active_dma_count(), 1);
    }

    #[test]
    fn test_04_eevdf_scheduler_and_sanitized_ring3_context() {
        let mut os = OxnbKernel::boot_new(2, 64);
        // Attempt to sneak IOPL=3 into Ring-3 RFLAGS -> kernel strips it
        let ctx = UserContext::new(0x401000, 0x7FFF_1000, 0x3000);
        assert!(ctx.is_sanitized());

        os.sched.enqueue(
            0,
            SchedTask {
                tid: 1,
                domain_id: 1,
                weight: 2048,
                vruntime: 0,
                vdeadline: 0,
                slice_ns: 1_000_000,
                ctx,
            },
        );
        os.sched.enqueue(
            0,
            SchedTask {
                tid: 2,
                domain_id: 1,
                weight: 1024,
                vruntime: 0,
                vdeadline: 0,
                slice_ns: 1_000_000,
                ctx,
            },
        );
        // Core 1 is empty -> must steal a task from Core 0
        let stolen = os.sched.schedule_next(1, 500_000).unwrap();
        assert!(stolen.tid == 1 || stolen.tid == 2);
        assert_eq!(os.sched.work_steals, 1);
    }

    #[test]
    fn test_05_driver_fault_isolation_and_zero_panic_restart() {
        let mut os = OxnbKernel::boot_new(2, 64);
        let d_drv = os.domains.spawn_domain("virtio_net_drv", 50);

        let manifest = DriverManifest {
            magic: DDI_MAGIC,
            version: DDI_VERSION,
            vendor_id: 0x1AF4,
            device_id: 0x1000,
            class_code: DeviceClass::Network as u8,
            tier: DriverTier::Ring3Shim as u8,
            bar_mask: 0x1,
            dma_max_bytes: 1024 * 1024,
            watchdog_budget_ms: 50,
            requested_rights: RIGHT_DMA | RIGHT_IRQ,
            reserved: 0,
        };
        os.ddi.register_driver(d_drv, manifest).unwrap();
        let uf = os.phys_pool.alloc_uframe(false).unwrap();
        os.iommu.map_dma_uframe(&os.phys_pool, d_drv, 0x5000, &uf).unwrap();
        let drv_cap = os.caps.mint(d_drv, CapKind::DmaBuffer, uf.paddr, RIGHT_DMA).unwrap();

        // Watchdog fuel exhaustion triggers isolated domain recovery (zero kernel panic)
        assert_eq!(os.domains.consume_fuel(d_drv, 60), Err(SysError::Busy));
        let restarts = os.fault_and_recover_domain(d_drv).unwrap();
        assert_eq!(restarts, 1);
        // Old capabilities and IOMMU DMA mappings were automatically revoked
        assert_eq!(os.caps.lookup(drv_cap, RIGHT_DMA), Err(SysError::BadCap));
        assert_eq!(os.iommu.active_dma_count(), 0);
    }

    #[test]
    fn test_06_vista_zero_copy_gui_blocks_keylogger_and_unauthorized_capture() {
        let mut os = OxnbKernel::boot_new(2, 64);
        let d_term = os.domains.spawn_domain("terminal_app", 100);
        let d_spy = os.domains.spawn_domain("background_spyware", 100);

        let s_term = os.vista.create_surface(d_term, 800, 600, PixelFormat::Argb8888);
        let _s_spy = os.vista.create_surface(d_spy, 200, 200, PixelFormat::Argb8888);
        os.vista.set_focus(s_term).unwrap();

        let uf = os.phys_pool.alloc_uframe(false).unwrap();
        let buf_cap = os.caps.mint(d_term, CapKind::UntypedFrame, uf.paddr, RIGHT_READ | RIGHT_WRITE).unwrap();
        os.vista.attach_buffer(d_term, s_term, 0, buf_cap).unwrap();
        os.vista
            .commit_frame(
                d_term,
                VistaCommitMsg {
                    surface_id: s_term,
                    buf_index: 0,
                    damage: VistaDamageRect { x: 0, y: 0, w: 800, h: 600 },
                    fence_seq: 1,
                    timestamp_ns: 1000,
                    flags: 0,
                },
            )
            .unwrap();

        // Keystroke goes ONLY to focused terminal surface
        os.vista
            .dispatch_input(VistaInputEvent {
                target_surface: 0,
                kind: InputKind::KeyDown as u8,
                modifiers: 0,
                code: b'A' as u16,
                value: 1,
                x: 0,
                y: 0,
                timestamp_ns: 1005,
            })
            .unwrap();

        // Background spyware tries to snoop terminal's input -> BLOCKED
        assert_eq!(os.vista.poll_input(d_spy, s_term), Err(SysError::PermDenied));
        assert_eq!(os.vista.blocked_keylogger_reads, 1);

        // Unauthorized screen capture without RIGHT_SCREEN -> BLOCKED
        let bad_cap = os.caps.mint(d_spy, CapKind::VistaSurface, 0, RIGHT_READ).unwrap();
        assert_eq!(os.vista.request_screen_capture(&os.caps, bad_cap), Err(SysError::PermDenied));
        assert_eq!(os.vista.blocked_screen_captures, 1);

        // Authorized screen capture with explicit RIGHT_SCREEN -> ALLOWED
        let ok_cap = os.caps.mint(d_term, CapKind::VistaSurface, 0, RIGHT_SCREEN).unwrap();
        assert_eq!(os.vista.request_screen_capture(&os.caps, ok_cap).unwrap(), (1280, 720));
    }

    #[test]
    fn test_07_aegis_6_layer_zero_av_ransomware_and_exfil_immunity() {
        let mut os = OxnbKernel::boot_new(2, 64);

        // Layer 1: Unsigned downloaded payload blocked; verified binary allowed
        let legit_bin = b"\x7fELF-oxnb-verified-calculator-v1";
        let malware_bin = b"\x7fELF-trojan-dropper-unsigned";
        os.aegis.allow_executable(legit_bin);
        assert!(os.aegis.verify_exec(legit_bin).is_ok());
        assert_eq!(os.aegis.verify_exec(malware_bin), Err(SysError::PermDenied));

        // Layer 4: Immutable OS Core Merkle check detects rootkit tampering
        assert!(os.aegis.verify_immutable_core(&[
            b"oxnb-tcb-v1.0.0-verified",
            b"oxnb-os-v1.0.0-forbid-unsafe",
            b"oxnb-aegis-v1.0.0-active",
        ]));
        assert!(!os.aegis.verify_immutable_core(&[
            b"oxnb-tcb-v1.0.0-ROOTKIT-PATCHED",
            b"oxnb-os-v1.0.0-forbid-unsafe",
            b"oxnb-aegis-v1.0.0-active",
        ]));

        // Layer 3: In-Kernel Anti-Ransomware Shield (Shannon Entropy + Velocity + Auto CoW Rollback)
        let d_ransom = os.domains.spawn_domain("fake_pdf_viewer", 500);
        let c1 = os.create_file_with_cap(d_ransom, "/docs/a.txt", b"Family photo metadata").unwrap();
        let c2 = os.create_file_with_cap(d_ransom, "/docs/b.txt", b"Bank statement 2026").unwrap();
        let c3 = os.create_file_with_cap(d_ransom, "/docs/c.txt", b"Source code archive").unwrap();

        let mut rng = DstRng::new(0xDEAD_BEEF_CAFE_BABEu64);
        let enc1 = rng.fill_high_entropy(1024);
        let enc2 = rng.fill_high_entropy(1024);
        let enc3 = rng.fill_high_entropy(1024);
        assert!(shannon_entropy_milli(&enc1) >= 7000);
        assert!(shannon_entropy_milli(b"Plain English text repeated repeated") < 5000);

        assert!(os.secure_write_file(d_ransom, c1, &enc1, 10).is_ok());
        assert!(os.secure_write_file(d_ransom, c2, &enc2, 11).is_ok());
        // 3rd high-entropy overwrite triggers immediate FREEZE + 100% CoW ROLLBACK!
        assert_eq!(os.secure_write_file(d_ransom, c3, &enc3, 12), Err(SysError::AegisFrozen));
        assert!(os.domains.is_frozen(d_ransom));
        assert_eq!(os.aegis.ransomware_freezes, 1);

        // Verify ALL 3 files are 100% intact (0 files encrypted!)
        assert_eq!(os.vfs.read_by_path("/docs/a.txt").unwrap(), b"Family photo metadata");
        assert_eq!(os.vfs.read_by_path("/docs/b.txt").unwrap(), b"Bank statement 2026");
        assert_eq!(os.vfs.read_by_path("/docs/c.txt").unwrap(), b"Source code archive");

        // Layer 6: Outbound C2 exfiltration blocked without NetCap
        let bad_net = os.caps.mint(d_ransom, CapKind::NetEndpoint, 1, RIGHT_NET).unwrap();
        assert_eq!(
            os.net_gate.authorize_send(&os.caps, d_ransom, bad_net, 0xC000_0201, 4444),
            Err(SysError::PermDenied)
        );
        assert_eq!(os.net_gate.blocked_exfil_attempts, 1);
    }

    #[test]
    fn test_08_treesls_checkpoint_restore_and_torn_corruption_rejection() {
        let mut os = OxnbKernel::boot_new(2, 64);
        let d1 = os.domains.spawn_domain("db_service", 100);
        let _ = os.create_file_with_cap(d1, "/var/state.db", b"tx_committed_v1").unwrap();

        let mut blob = os.create_checkpoint(42);
        // Mutate live state then restore from checkpoint
        let _ = os.create_file_with_cap(d1, "/var/ephemeral.tmp", b"temp").unwrap();

        let meta = os.verify_and_restore_checkpoint(&blob).unwrap();
        assert_eq!(meta.seq_no, 42);
        assert_eq!(meta.file_count, 1);
        assert_eq!(os.vfs.read_by_path("/var/state.db").unwrap(), b"tx_committed_v1");
        assert!(os.vfs.read_by_path("/var/ephemeral.tmp").is_none());

        // Corrupt 1 bit in checkpoint -> MUST reject without wiping live VFS
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        assert_eq!(os.verify_and_restore_checkpoint(&blob), Err(SysError::CorruptChecksum));
        assert_eq!(os.vfs.read_by_path("/var/state.db").unwrap(), b"tx_committed_v1");
    }

    #[test]
    fn test_09_bpf_fault_policy_and_sha256_vector() {
        // FIPS 180-4 standard SHA-256("abc") test vector
        let digest = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);

        assert_eq!(
            oxnb_os::vfs_storage::CapabilityVfs::evaluate_fault_policy(true, false, true),
            PageFaultAction::CopyOnWrite
        );
        assert_eq!(
            oxnb_os::vfs_storage::CapabilityVfs::evaluate_fault_policy(false, true, true),
            PageFaultAction::PrefetchCluster(4)
        );
        assert_eq!(
            oxnb_os::vfs_storage::CapabilityVfs::evaluate_fault_policy(false, false, false),
            PageFaultAction::DenyAccess
        );
    }

    #[test]
    fn test_10_deterministic_simulation_exact_seed_replay() {
        for seed in [1u64, 42, 0x5A5A_1234u64.wrapping_add(7), 0x2026_1216_0001u64] {
            let h1 = run_deterministic_sim(seed, 500);
            let h2 = run_deterministic_sim(seed, 500);
            assert_eq!(h1, h2, "DST replay mismatch for seed {}", seed);
        }
    }

    #[test]
    fn test_11_hardening_regression_loopholes_closed() {
        let mut os = OxnbKernel::boot_new(0, 64); // 0 cores must safely clamp to 1 (no div-by-zero)

        // 1. Out-of-bounds physical address above pool_end must classify as Sensitive (blocks high-MMIO DMA)
        assert_eq!(os.phys_pool.classify_paddr(0xFFFF_F000), MemoryClass::Sensitive);
        let d_drv = os.domains.spawn_domain("rogue_pci", 50);
        assert_eq!(
            os.iommu.try_map_raw_dma(&os.phys_pool, d_drv, 0x1000, 0xFFFF_F000, 4096),
            Err(SysError::PermDenied)
        );

        // 2. EEVDF slice_ns = u64::MAX must saturate without overflow panic or wrap-to-zero priority hijack
        let ctx = UserContext::new(0x4000, 0x7FFF_0000, 0);
        os.sched.enqueue(
            0,
            SchedTask {
                tid: 99,
                domain_id: 1,
                weight: 1024,
                vruntime: 0,
                vdeadline: 0,
                slice_ns: u64::MAX,
                ctx,
            },
        );
        let picked = os.sched.schedule_next(0, u64::MAX).unwrap();
        assert_eq!(picked.tid, 99);

        // 3. Malicious TreeSLS checkpoint claiming file_count = u32::MAX must NOT OOM-panic
        let mut crafted = vec![0u8; 32];
        crafted[0..8].copy_from_slice(&oxnb_proto::sys::CHECKPOINT_MAGIC);
        crafted[8..10].copy_from_slice(&oxnb_proto::sys::CHECKPOINT_VERSION.to_le_bytes());
        crafted[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        let empty_crc = crc32c(&[]);
        crafted[28..32].copy_from_slice(&empty_crc.to_le_bytes());
        assert_eq!(os.verify_and_restore_checkpoint(&crafted), Err(SysError::CorruptChecksum));

        // 4. Zero-padded ransomware evasion attack: 256B high-entropy ciphertext + 2048B zeros
        // Whole-file entropy drops below 2.0, but chunked max-entropy catches it immediately!
        let d_pad = os.domains.spawn_domain("padded_ransomware", 500);
        let f1 = os.create_file_with_cap(d_pad, "/vault/1.doc", b"Secret 1").unwrap();
        let f2 = os.create_file_with_cap(d_pad, "/vault/2.doc", b"Secret 2").unwrap();
        let f3 = os.create_file_with_cap(d_pad, "/vault/3.doc", b"Secret 3").unwrap();
        let mut padded_enc = vec![0u8; 256 + 2048];
        for i in 0..256 {
            padded_enc[i] = i as u8;
        }
        assert!(shannon_entropy_milli(&padded_enc) < 3000); // Whole-file entropy looks "benign"!
        assert!(os.secure_write_file(d_pad, f1, &padded_enc, 10).is_ok());
        assert!(os.secure_write_file(d_pad, f2, &padded_enc, 11).is_ok());
        assert_eq!(os.secure_write_file(d_pad, f3, &padded_enc, 12), Err(SysError::AegisFrozen));
        assert_eq!(os.vfs.read_by_path("/vault/1.doc").unwrap(), b"Secret 1");
        assert_eq!(os.vfs.read_by_path("/vault/2.doc").unwrap(), b"Secret 2");
        assert_eq!(os.vfs.read_by_path("/vault/3.doc").unwrap(), b"Secret 3");
    }
}
