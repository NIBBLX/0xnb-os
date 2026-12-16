# 0xNB-OS v1.0.0 — Verified Single-Level Capability Framekernel

**NIBBLX · Own Every Bit.**

`0xNB-OS` is a clean-slate, bare-metal `x86_64` operating system kernel engineered from scratch in `#![no_std]` Rust + NASM assembly + C11 ABI headers. It synthesizes the strongest 2023–2026 systems research breakthroughs into a single cohesive architecture:

- **Minimal Trusted Computing Base (`oxnb-tcb`)** separated from **100% `#![forbid(unsafe_code)]` OS services (`oxnb-os`)** and wire protocols (`oxnb-proto`)
- **Single-Level Transactional MMU (`CortenMM`)** eliminating dual VMA/page-table divergence with hardware `NXE` (`W^X`) and `CR0.WP`
- **2-Tier Universal Driver Model (`0xNB-DDI`)** + **C11 Legacy Linux/PCI Driver Shim (`c_sdk/include/oxnb/ddi_compat.h`)** jailed behind IOMMU + `Semisolate` zero-panic crash recovery
- **Zero-Copy Capability GUI Compositor (`0xNB-Vista` + `libvista.h`)** with structural anti-keylogger and anti-screen-capture isolation
- **In-Kernel 6-Layer Zero-AV Malware & Ransomware Immunity (`0xNB-Aegis`)** with pure-integer Shannon entropy + write-velocity detection, automatic domain FREEZE, and 100% Copy-on-Write (CoW) rollback
- **Whole-System Incremental Checkpointing (`TreeSLS`)** with Castagnoli CRC32C torn-snapshot corruption rejection
- **64-bit Seed Deterministic Kernel Simulator (`oxnb-dst`)** for exact bug replay

## Architecture (11 Modules + 5 Fixed-Layout Binary Protocols)

| Layer | Crate / Path | Safety | Modules / Protocols |
| :--- | :--- | :--- | :--- |
| **Wire ABI** | `crates/oxnb-proto` | `#![forbid(unsafe_code)]` | `0xNB-CAP`, `0xNB-IPC` (64B), `0xNB-DDI` (40B), `0xNB-Vista` (32B), `0xNB-SYS`, FIPS 180-4 SHA-256, CRC32C, Fixed-Point Shannon Entropy |
| **Trusted Core** | `crates/oxnb-tcb` | Minimal `unsafe` (5 tokens) | Mod 1: Boot/Arch · Mod 2: `PhysCap` Zero-on-Alloc · Mod 3: `CortenMM` · Mod 4: `IOMMU` BYOVD Guard |
| **Safe OS Services** | `crates/oxnb-os` | `#![forbid(unsafe_code)]` | Mod 5: Per-CPU Slab · Mod 6: `EEVDF` SMP · Mod 7: `Semisolate` Fault Domains · Mod 8: CoW VFS + `bpf_fault` · Mod 9: `0xNB-IPC` + `0xNB-Vista` · Mod 10: `TreeSLS` · Mod 11: `0xNB-Aegis` |
| **Bare-Metal Kernel** | `crates/oxnb-kernel` | `x86_64-unknown-none` | Multiboot2 32→64-bit bootstrap (`NXE`+`WP`+`SSE`), Strict W^X ELF64 `PHDRS`, `COM1` UART serial debug, 12-stage live QEMU self-test |
| **Deterministic Sim** | `crates/oxnb-dst` | `#![forbid(unsafe_code)]` | 64-bit seed PRNG deterministic replay + 10 security & fault-injection suites |
| **C11 Driver & GUI SDK** | `c_sdk/` | C11 (`-Werror`, ASan/UBSan) | `ddi_compat.h` (legacy PCI shim) + `libvista.h` (zero-copy GUI ABI) |

## Quick Start

```bash
# 1. Run all 10 deterministic simulator & security tests
make test

# 2. Compile & run C11 Legacy Driver Shim + libvista ABI under ASan + UBSan
make c-sdk

# 3. Build bare-metal x86_64 Multiboot2 ISO and boot LIVE in QEMU
make qemu

# 4. Run Strict W^X ELF64 + #![forbid(unsafe_code)] audit
make audit
```

## Research Foundations

- **Asterinas Framekernel** (USENIX ATC 2025) — Minimal TCB / safe OS split
- **CortenMM** (SOSP 2025 Best Paper) — Single-level transactional memory management
- **TreeSLS** (SOSP 2023 Best Paper) — Capability-tree whole-system checkpointing
- **bpf_fault** (SOSP 2026 Best Paper) — Verified in-kernel custom page-fault policies
- **Semisolates & Try** (OSDI 2026 Best Paper) — Transactional rollback of faulted components

## License & Author

- **Author**: Akash Patra (`ORCID: 0009-0002-6774-7734`)
- **License**: Apache-2.0
