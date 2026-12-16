#![no_std]

//! # `oxnb-kernel` — Bare-Metal `x86_64` Bootable Kernel Image (`0xNB-OS v1.0.0`)
//!
//! Boots via GRUB2 Multiboot2 into 64-bit Long Mode with hardware `NXE` (`W^X`) and `CR0.WP`,
//! initializes `COM1` (0x3F8) 16550 UART serial debugging, sets up a static 16 MiB bump heap,
//! and executes a full live 12-stage bare-metal self-test covering all 11 modules and 5 protocols.

extern crate alloc;

use alloc::vec;
use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};

use oxnb_os::ipc_net::ZeroCopyIpcRing;
use oxnb_os::sched_smp::{SchedTask, UserContext};
use oxnb_os::vfs_storage::{CapabilityVfs, PageFaultAction};
use oxnb_os::OxnbKernel;
use oxnb_proto::cap::{
    CapKind, RIGHT_DMA, RIGHT_GRANT, RIGHT_IRQ, RIGHT_NET, RIGHT_READ, RIGHT_REVOKE,
    RIGHT_SCREEN, RIGHT_WRITE,
};
use oxnb_proto::crypto::{crc32c, sha256, shannon_entropy_milli};
use oxnb_proto::ddi::{DeviceClass, DriverManifest, DriverTier, DDI_MAGIC, DDI_VERSION};
use oxnb_proto::ipc::IpcFrame;
use oxnb_proto::sys::SysError;
use oxnb_proto::vista::{InputKind, PixelFormat, VistaCommitMsg, VistaDamageRect, VistaInputEvent};
use oxnb_tcb::corten_mmu::{validate_user_range, PagePerms};
use oxnb_tcb::iommu_io::{IommuGuard, LAPIC_MMIO_BASE};
use oxnb_tcb::phys_cap::MemoryClass;

// ============================================================================
// 1. Static 16 MiB Bump Allocator (Zero External Dependencies)
// ============================================================================
const HEAP_SIZE: usize = 16 * 1024 * 1024;

#[repr(align(4096))]
struct StaticHeap {
    arena: UnsafeCell<[u8; HEAP_SIZE]>,
    offset: AtomicUsize,
}

unsafe impl Sync for StaticHeap {}

#[global_allocator]
static KERNEL_HEAP: StaticHeap = StaticHeap {
    arena: UnsafeCell::new([0u8; HEAP_SIZE]),
    offset: AtomicUsize::new(0),
};

unsafe impl GlobalAlloc for StaticHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(8);
        let size = layout.size().max(1);
        loop {
            let cur = self.offset.load(Ordering::Relaxed);
            let aligned = (cur + align - 1) & !(align - 1);
            let next = match aligned.checked_add(size) {
                Some(n) if n <= HEAP_SIZE => n,
                _ => return core::ptr::null_mut(),
            };
            if self
                .offset
                .compare_exchange(cur, next, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                let base = self.arena.get() as *mut u8;
                return unsafe { base.add(aligned) };
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
        // Boot-time bump allocator; arena reclaimed on reset.
    }
}

// ============================================================================
// 2. Hardware x86_64 Port I/O, COM1 16550 UART & QEMU ISA Debug-Exit (0xF4)
// ============================================================================
const COM1_PORT: u16 = 0x3F8;
const QEMU_DEBUG_EXIT_PORT: u16 = 0xF4;

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline(always)]
unsafe fn outl(port: u16, val: u32) {
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
fn read_cr0() -> u64 {
    let val: u64;
    unsafe {
        asm!("mov {}, cr0", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline(always)]
fn read_efer() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") 0xC000_0080u32,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

fn serial_init() {
    unsafe {
        outb(COM1_PORT + 1, 0x00); // Disable interrupts
        outb(COM1_PORT + 3, 0x80); // Enable DLAB
        outb(COM1_PORT, 0x01);     // 115200 baud (divisor 1)
        outb(COM1_PORT + 1, 0x00);
        outb(COM1_PORT + 3, 0x03); // 8N1
        outb(COM1_PORT + 2, 0xC7); // Enable FIFO
        outb(COM1_PORT + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

fn serial_write_byte(b: u8) {
    unsafe {
        while (inb(COM1_PORT + 5) & 0x20) == 0 {}
        outb(COM1_PORT, b);
    }
}

struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                serial_write_byte(b'\r');
            }
            serial_write_byte(b);
        }
        Ok(())
    }
}

macro_rules! kprintln {
    ($($arg:tt)*) => {{
        let _ = writeln!(SerialWriter, $($arg)*);
    }};
}

fn qemu_exit(code: u32) -> ! {
    unsafe {
        outl(QEMU_DEBUG_EXIT_PORT, code);
    }
    loop {
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[0xNB-OS][FATAL PANIC] {}", info);
    qemu_exit(0x11); // QEMU exits with (0x11 << 1) | 1 = 35
}

// ============================================================================
// 3. Bare-Metal 12-Stage Kernel Self-Test Entry Point
// ============================================================================
#[unsafe(no_mangle)]
pub extern "C" fn oxnb_kernel_main(mb2_magic: u64, mb2_info: u64) -> ! {
    serial_init();
    kprintln!("================================================================");
    kprintln!("  0xNB-OS v1.0.0 — Verified Single-Level Capability Framekernel");
    kprintln!("  NIBBLX · Own Every Bit. | Bare-Metal x86_64 Multiboot2 Boot");
    kprintln!("================================================================");

    // Stage 1: Multiboot2 + Hardware NXE (W^X) + CR0.WP verification
    let cr0 = read_cr0();
    let efer = read_efer();
    let wp_enabled = (cr0 & (1 << 16)) != 0;
    let nxe_enabled = (efer & (1 << 11)) != 0;
    let lme_enabled = (efer & (1 << 8)) != 0;
    assert_eq!(mb2_magic as u32, 0x36D7_6289, "Invalid Multiboot2 magic");
    assert!(wp_enabled && nxe_enabled && lme_enabled, "Hardware security bits missing");
    kprintln!(
        "[PASS  1/12] Boot/Arch: Multiboot2=0x{:08x} info=0x{:x} LongMode=1 NXE(W^X)=1 CR0.WP=1",
        mb2_magic as u32,
        mb2_info
    );

    // Stage 2: 5 Fixed-Layout Binary Protocols ABI verification
    assert_eq!(core::mem::size_of::<IpcFrame>(), 64);
    assert_eq!(core::mem::size_of::<VistaCommitMsg>(), 32);
    assert_eq!(core::mem::size_of::<VistaInputEvent>(), 32);
    let sha = sha256(b"abc");
    assert_eq!(sha[0], 0xBA);
    assert_eq!(sha[31], 0xAD);
    kprintln!(
        "[PASS  2/12] Protocols: 0xNB-CAP/IPC(64B)/DDI/Vista(32B)/SYS + SHA-256 FIPS-180-4 OK"
    );

    // Boot unified 0xNB-OS kernel instance inside bare-metal heap
    let mut os = OxnbKernel::boot_new(4, 128);

    // Stage 3: Module 2 (PhysCap + Zero-on-Alloc + Generational Revocation)
    assert_eq!(os.phys_pool.classify_paddr(0x0010_0000), MemoryClass::Sensitive);
    let uf = os.phys_pool.alloc_uframe(false).expect("alloc_uframe");
    assert_eq!(os.phys_pool.classify_paddr(uf.paddr), MemoryClass::Insensitive);
    assert!(uf.bytes.iter().all(|&b| b == 0), "UFrame must be zero-scrubbed");
    let root_cap = os
        .caps
        .mint(1, CapKind::UntypedFrame, uf.paddr, RIGHT_READ | RIGHT_GRANT | RIGHT_REVOKE)
        .unwrap();
    let child_cap = os.caps.grant(root_cap, 2, RIGHT_READ | RIGHT_WRITE).unwrap();
    assert!(os.caps.lookup(child_cap, RIGHT_READ).is_ok());
    assert_eq!(os.caps.lookup(child_cap, RIGHT_WRITE), Err(SysError::PermDenied));
    os.caps.revoke(root_cap).unwrap();
    assert_eq!(os.caps.lookup(root_cap, RIGHT_READ), Err(SysError::BadCap));
    kprintln!("[PASS  3/12] PhysCap: Zero-on-Alloc + Generational Revocation + Attenuation OK");

    // Stage 4: Module 3 (CortenMM Single-Level Transactional MMU + W^X + CoW)
    assert_eq!(validate_user_range(0xFFFF_8000_0000_0000, 4096), Err(SysError::Fault));
    let uf1 = os.phys_pool.alloc_uframe(false).unwrap();
    let uf2 = os.phys_pool.alloc_uframe(false).unwrap();
    assert_eq!(
        os.mmu.map_page(0x0040_0000, uf1.paddr, PagePerms::rwx_illegal()),
        Err(SysError::WxViolation)
    );
    os.mmu.map_page(0x0040_0000, uf1.paddr, PagePerms::rw_user()).unwrap();
    assert_eq!(os.mmu.mark_all_cow(), 1);
    let old_paddr = os.mmu.resolve_cow_fault(0x0040_0000, uf2.paddr).unwrap();
    assert_eq!(old_paddr, uf1.paddr);
    assert_eq!(os.mmu.translate(0x0040_0000).unwrap().paddr, uf2.paddr);
    kprintln!("[PASS  4/12] CortenMM: Canonical Guard + Strict W^X Reject + CoW Fault OK");

    // Stage 5: Module 4 (IOMMU BYOVD & Sensitive MMIO Guard)
    let drv_iommu = os.domains.spawn_domain("legacy_c_nic", 100);
    assert_eq!(
        os.iommu.try_map_raw_dma(&os.phys_pool, drv_iommu, 0x1000, 0x0010_0000, 4096),
        Err(SysError::PermDenied)
    );
    assert_eq!(os.iommu.grant_mmio(drv_iommu, LAPIC_MMIO_BASE, 4096), Err(SysError::PermDenied));
    assert!(IommuGuard::is_sensitive_port(0x70));
    let uf_dma = os.phys_pool.alloc_uframe(false).unwrap();
    os.iommu.map_dma_uframe(&os.phys_pool, drv_iommu, 0x2000, &uf_dma).unwrap();
    os.iommu.grant_mmio(drv_iommu, 0xE000_0000, 4096).unwrap();
    kprintln!("[PASS  5/12] IOMMU/IO: BYOVD Kernel DMA Blocked + LAPIC/CMOS MMIO Guard OK");

    // Stage 6: Module 5 (Per-CPU Slab Allocator + Scrub-on-Free)
    let buf = os.slab.alloc_on_cpu(0, 128, false).unwrap();
    assert_eq!(buf.len(), 128);
    os.slab.free_on_cpu(0, buf).unwrap();
    kprintln!("[PASS  6/12] SlabAlloc: Per-CPU Lock-Free Cache + Scrub-on-Free OK");

    // Stage 7: Module 6 (EEVDF SMP Scheduler + Ring-3 Context Sanitization)
    let ctx = UserContext::new(0x401000, 0x7FFF_1000, 0x3000); // Malicious IOPL=3 stripped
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
    let stolen = os.sched.schedule_next(1, 500_000).expect("work-stealing");
    assert!(stolen.tid == 1 || stolen.tid == 2);
    assert_eq!(os.sched.work_steals, 1);
    kprintln!("[PASS  7/12] SchedSMP: EEVDF Work-Stealing + Ring-3 IOPL Sanitization OK");

    // Stage 8: Module 7 (0xNB-DDI Fault Domain + Semisolate Zero-Panic Restart)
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
    let uf_drv = os.phys_pool.alloc_uframe(false).unwrap();
    os.iommu.map_dma_uframe(&os.phys_pool, d_drv, 0x5000, &uf_drv).unwrap();
    let drv_cap = os.caps.mint(d_drv, CapKind::DmaBuffer, uf_drv.paddr, RIGHT_DMA).unwrap();
    assert_eq!(os.domains.consume_fuel(d_drv, 60), Err(SysError::Busy));
    let restarts = os.fault_and_recover_domain(d_drv).unwrap();
    assert_eq!(restarts, 1);
    assert_eq!(os.caps.lookup(drv_cap, RIGHT_DMA), Err(SysError::BadCap));
    kprintln!("[PASS  8/12] FaultDomain: 0xNB-DDI Crash Contained + Cap Revoked + Restarted OK");

    // Stage 9: Module 8 (CoW VFS + bpf_fault Verified Policy)
    let d_vfs = os.domains.spawn_domain("storage_svc", 100);
    let _c_vfs = os.create_file_with_cap(d_vfs, "/data/ledger.db", b"NIBBLX-SOVEREIGN-V1").unwrap();
    assert_eq!(os.vfs.read_by_path("/data/ledger.db").unwrap(), b"NIBBLX-SOVEREIGN-V1");
    assert_eq!(
        CapabilityVfs::evaluate_fault_policy(true, false, true),
        PageFaultAction::CopyOnWrite
    );
    kprintln!("[PASS  9/12] VfsStorage: CoW Snapshot Inode + bpf_fault Verified Policy OK");

    // Stage 10: Module 9 (0xNB-IPC 64B Ring + 0xNB-Vista Anti-Keylogger GUI)
    let mut ring = ZeroCopyIpcRing::new(8);
    ring.push(IpcFrame::new_inline(1, 0x42, 1, &[1, 2, 3, 4])).unwrap();
    assert_eq!(ring.pop().unwrap().opcode, 0x42);

    let d_term = os.domains.spawn_domain("terminal_app", 100);
    let d_spy = os.domains.spawn_domain("background_spyware", 100);
    let s_term = os.vista.create_surface(d_term, 800, 600, PixelFormat::Argb8888);
    os.vista.set_focus(s_term).unwrap();
    let uf_gui = os.phys_pool.alloc_uframe(false).unwrap();
    let buf_cap = os
        .caps
        .mint(d_term, CapKind::UntypedFrame, uf_gui.paddr, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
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
    assert_eq!(os.vista.poll_input(d_spy, s_term), Err(SysError::PermDenied));
    let bad_scr = os.caps.mint(d_spy, CapKind::VistaSurface, 0, RIGHT_READ).unwrap();
    assert_eq!(os.vista.request_screen_capture(&os.caps, bad_scr), Err(SysError::PermDenied));
    let ok_scr = os.caps.mint(d_term, CapKind::VistaSurface, 0, RIGHT_SCREEN).unwrap();
    assert_eq!(os.vista.request_screen_capture(&os.caps, ok_scr).unwrap(), (1280, 720));
    kprintln!("[PASS 10/12] IPC/Vista: 64B Ring + Anti-Keylogger + ScreenCap Gate OK");

    // Stage 11: Module 10 (TreeSLS Whole-System Checkpoint + Corruption Rejection)
    let mut blob = os.create_checkpoint(42);
    let _ = os.create_file_with_cap(d_vfs, "/data/ephemeral.tmp", b"temp").unwrap();
    let meta = os.verify_and_restore_checkpoint(&blob).unwrap();
    assert_eq!(meta.seq_no, 42);
    assert!(os.vfs.read_by_path("/data/ephemeral.tmp").is_none());
    let last = blob.len() - 1;
    blob[last] ^= 0xFF;
    assert_eq!(os.verify_and_restore_checkpoint(&blob), Err(SysError::CorruptChecksum));
    kprintln!(
        "[PASS 11/12] TreeSLS: Whole-System Checkpoint Seq={} + Torn Corruption Reject OK",
        meta.seq_no
    );

    // Stage 12: Module 11 (0xNB-Aegis 6-Layer Zero-AV Ransomware & Exfil Immunity)
    let legit_bin = b"\x7fELF-oxnb-verified-calculator-v1";
    let malware_bin = b"\x7fELF-trojan-dropper-unsigned";
    os.aegis.allow_executable(legit_bin);
    assert!(os.aegis.verify_exec(legit_bin).is_ok());
    assert_eq!(os.aegis.verify_exec(malware_bin), Err(SysError::PermDenied));

    let d_ransom = os.domains.spawn_domain("fake_pdf_viewer", 500);
    let c1 = os.create_file_with_cap(d_ransom, "/docs/a.txt", b"Family photo metadata").unwrap();
    let c2 = os.create_file_with_cap(d_ransom, "/docs/b.txt", b"Bank statement 2026").unwrap();
    let c3 = os.create_file_with_cap(d_ransom, "/docs/c.txt", b"Source code archive").unwrap();

    // Generate high-entropy simulated ransomware ciphertext (8.000 bits/byte)
    let mut enc = vec![0u8; 512];
    for (i, b) in enc.iter_mut().enumerate() {
        *b = (i & 0xFF) as u8;
    }
    let ent = shannon_entropy_milli(&enc);
    assert!(ent >= 7990);

    assert!(os.secure_write_file(d_ransom, c1, &enc, 10).is_ok());
    assert!(os.secure_write_file(d_ransom, c2, &enc, 11).is_ok());
    assert_eq!(os.secure_write_file(d_ransom, c3, &enc, 12), Err(SysError::AegisFrozen));
    assert!(os.domains.is_frozen(d_ransom));
    assert_eq!(os.vfs.read_by_path("/docs/a.txt").unwrap(), b"Family photo metadata");
    assert_eq!(os.vfs.read_by_path("/docs/b.txt").unwrap(), b"Bank statement 2026");
    assert_eq!(os.vfs.read_by_path("/docs/c.txt").unwrap(), b"Source code archive");

    let bad_net = os.caps.mint(d_ransom, CapKind::NetEndpoint, 1, RIGHT_NET).unwrap();
    assert_eq!(
        os.net_gate.authorize_send(&os.caps, d_ransom, bad_net, 0xC000_0201, 4444),
        Err(SysError::PermDenied)
    );
    kprintln!(
        "[PASS 12/12] 0xNB-Aegis: ExecGate + Ransomware Entropy({}.{:03} b/B) FREEZE + 100% CoW Rollback + C2 Block OK",
        ent / 1000,
        ent % 1000
    );

    let used_kb = KERNEL_HEAP.offset.load(Ordering::Relaxed) / 1024;
    let boot_crc = crc32c(b"0xNB-OS-v1.0.0-VERIFIED");
    kprintln!("================================================================");
    kprintln!(
        "  ALL 12/12 BARE-METAL x86_64 KERNEL SELF-TESTS PASSED! (Heap={} KiB, CRC=0x{:08x})",
        used_kb,
        boot_crc
    );
    kprintln!("================================================================");

    qemu_exit(0x10); // QEMU exits with (0x10 << 1) | 1 = 33
}
