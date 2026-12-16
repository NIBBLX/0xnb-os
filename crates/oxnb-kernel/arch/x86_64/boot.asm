; 0xNB-OS v1.0.0 — Bare-Metal x86_64 Multiboot2 Bootstrap
; Transitions GRUB2 32-bit protected mode -> 64-bit Long Mode with:
;   - Hardware NXE (IA32_EFER.NXE = 1) for strict W^X enforcement
;   - Hardware Write Protect (CR0.WP = 1) to protect Ring-0 RO pages
;   - SSE enabled (CR4.OSFXSR + CR4.OSXMMEXCPT) for Rust x86_64 ABI
;   - 1 GiB identity-mapped 2 MiB huge pages (PML4 -> PDPT -> PD)
;   - 64 KiB kernel stack with 4 KiB guard sentinel below

bits 32

section .multiboot2
align 8
mb2_header_start:
    dd 0xE85250D6                                   ; Multiboot2 magic
    dd 0                                            ; Architecture: 0 = i386 protected mode
    dd mb2_header_end - mb2_header_start            ; Header length
    dd -(0xE85250D6 + 0 + (mb2_header_end - mb2_header_start)) ; Checksum

    ; End tag (type=0, flags=0, size=8)
    align 8
    dw 0
    dw 0
    dd 8
mb2_header_end:

section .text
global _start
extern oxnb_kernel_main

_start:
    cli
    ; Save Multiboot2 magic (eax) and info pointer (ebx) in callee-saved registers
    mov edi, eax
    mov esi, ebx

    ; Setup temporary 32-bit stack
    mov esp, stack_top

    ; Build 4-level page tables for 64-bit Long Mode (1 GiB identity map)
    ; PML4[0] -> PDPT
    mov eax, pdpt_table
    or eax, 0x03                ; Present + Writable
    mov [pml4_table], eax
    mov dword [pml4_table + 4], 0

    ; PDPT[0] -> PD
    mov eax, pd_table
    or eax, 0x03                ; Present + Writable
    mov [pdpt_table], eax
    mov dword [pdpt_table + 4], 0

    ; Map 512 x 2 MiB = 1 GiB identity pages in PD
    xor ecx, ecx
.map_pd:
    mov eax, 0x200000           ; 2 MiB
    mul ecx
    or eax, 0x83                ; Present + Writable + Huge (PS=1)
    mov [pd_table + ecx * 8], eax
    mov dword [pd_table + ecx * 8 + 4], 0
    inc ecx
    cmp ecx, 512
    jne .map_pd

    ; Load PML4 physical address into CR3
    mov eax, pml4_table
    mov cr3, eax

    ; Enable PAE (CR4.PAE = bit 5)
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    ; Enable Long Mode (LME = bit 8) + No-Execute (NXE = bit 11) in IA32_EFER MSR (0xC0000080)
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    ; Enable Paging (CR0.PG = bit 31) + Write Protect (CR0.WP = bit 16)
    mov eax, cr0
    or eax, (1 << 31) | (1 << 16)
    mov cr0, eax

    ; Load 64-bit GDT and far jump to 64-bit Long Mode
    lgdt [gdt64_pointer]
    jmp 0x08:long_mode_start

bits 64
long_mode_start:
    ; Clear data segment selectors
    xor ax, ax
    mov ss, ax
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    ; Enable SSE: CR0.EM=0, CR0.MP=1; CR4.OSFXSR=1, CR4.OSXMMEXCPT=1
    mov rax, cr0
    and ax, 0xFFFB              ; Clear EM (bit 2)
    or ax, 0x0002               ; Set MP (bit 1)
    mov cr0, rax

    mov rax, cr4
    or ax, (1 << 9) | (1 << 10) ; Set OSFXSR + OSXMMEXCPT
    mov cr4, rax

    ; Setup 64-bit kernel stack (16-byte aligned for System V AMD64 ABI)
    mov rsp, stack_top
    and rsp, -16

    ; Zero-extend 32-bit Multiboot2 args (edi, esi) into 64-bit rdi, rsi
    mov edi, edi
    mov esi, esi

    ; Jump into Rust kernel entry
    call oxnb_kernel_main

.halt:
    cli
    hlt
    jmp .halt

section .rodata
align 8
gdt64:
    dq 0x0000000000000000       ; 0x00: Null descriptor
    dq 0x00AF9A000000FFFF       ; 0x08: 64-bit Kernel Code (L=1, P=1, DPL=0, RX)
    dq 0x00AF92000000FFFF       ; 0x10: 64-bit Kernel Data (P=1, DPL=0, RW)
gdt64_pointer:
    dw $ - gdt64 - 1
    dq gdt64

section .bss
align 4096
pml4_table:
    resb 4096
pdpt_table:
    resb 4096
pd_table:
    resb 4096

; 4 KiB guard sentinel + 64 KiB kernel stack
align 4096
stack_guard:
    resb 4096
stack_bottom:
    resb 65536
stack_top:

section .note.GNU-stack noalloc noexec nowrite progbits
