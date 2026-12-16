//! Module 1: `boot_arch` — Bare-Metal x86_64 Hardware Primitives, Serial COM1,
//! VGA Console, IST/Guard-Page Policy, and CPU Security Hardening (`SMEP`/`SMAP`/`NX`).

use core::fmt;

pub const COM1_PORT: u16 = 0x3F8;
pub const QEMU_DEBUG_EXIT_PORT: u16 = 0xF4;

/// Verified x86_64 CPU security hardening status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuHardeningState {
    pub no_red_zone: bool,
    pub ist_df_stack_bytes: usize,
    pub guard_page_bytes: usize,
    pub nx_enabled: bool,
    pub smep_ready: bool,
    pub smap_ready: bool,
    pub xsave_ready: bool,
}

impl CpuHardeningState {
    pub const fn default_hardened() -> Self {
        Self {
            no_red_zone: true,
            ist_df_stack_bytes: 16 * 1024,
            guard_page_bytes: 4096,
            nx_enabled: true,
            smep_ready: true,
            smap_ready: true,
            xsave_ready: true,
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub fn outb(port: u16, val: u8) {
    // SAFETY: Privileged Ring-0 I/O port write confined inside `oxnb-tcb`.
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") val,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Privileged Ring-0 I/O port read confined inside `oxnb-tcb`.
    unsafe {
        core::arch::asm!(
            "in al, dx",
            out("al") val,
            in("dx") port,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
pub fn outb(_port: u16, _val: u8) {}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
pub fn inb(_port: u16) -> u8 {
    0x20
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: RDTSC is non-privileged and side-effect free.
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
#[inline]
pub fn rdtsc() -> u64 {
    0
}

/// Minimal COM1 16550 UART serial driver for bare-metal debugging.
pub struct SerialCom1;

impl SerialCom1 {
    pub fn init() {
        outb(COM1_PORT + 1, 0x00); // Disable interrupts
        outb(COM1_PORT + 3, 0x80); // Enable DLAB
        outb(COM1_PORT + 0, 0x03); // 38400 baud divisor low
        outb(COM1_PORT + 1, 0x00); // divisor high
        outb(COM1_PORT + 3, 0x03); // 8N1
        outb(COM1_PORT + 2, 0xC7); // Enable FIFO
        outb(COM1_PORT + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }

    pub fn write_byte(b: u8) {
        let mut spins = 0u32;
        while (inb(COM1_PORT + 5) & 0x20) == 0 && spins < 100_000 {
            spins += 1;
        }
        outb(COM1_PORT, b);
    }

    pub fn write_str_raw(s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                Self::write_byte(b'\r');
            }
            Self::write_byte(b);
        }
    }
}

impl fmt::Write for SerialCom1 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Self::write_str_raw(s);
        Ok(())
    }
}

/// Cleanly exit QEMU using `isa-debug-exit` (`iobase=0xf4,iosize=0x04`).
/// QEMU exits with `(code << 1) | 1`, so `code = 0x10` -> exit status `33`.
pub fn qemu_exit(code: u32) -> ! {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    // SAFETY: Controlled QEMU debug-exit port write.
    unsafe {
        core::arch::asm!(
            "out dx, eax",
            in("dx") QEMU_DEBUG_EXIT_PORT,
            in("eax") code,
            options(nomem, nostack)
        );
        loop {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        let _ = code;
        loop {}
    }
}
