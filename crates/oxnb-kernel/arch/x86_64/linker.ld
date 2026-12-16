/* 0xNB-OS v1.0.0 — Bare-Metal x86_64 ELF64 Linker Script (Strict W^X PHDRS) */
ENTRY(_start)

PHDRS {
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X (Read + Execute, NO Write) */
    rodata PT_LOAD FLAGS(4); /* PF_R        (Read Only) */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W (Read + Write, NO Execute) */
}

SECTIONS {
    . = 1M;

    .multiboot2 ALIGN(8) : {
        KEEP(*(.multiboot2))
    } :text

    .text ALIGN(4K) : {
        *(.text .text.*)
    } :text

    .rodata ALIGN(4K) : {
        *(.rodata .rodata.*)
    } :rodata

    .data ALIGN(4K) : {
        *(.data .data.*)
    } :data

    .bss ALIGN(4K) : {
        *(COMMON)
        *(.bss .bss.*)
    } :data

    /DISCARD/ : {
        *(.eh_frame)
        *(.comment)
        *(.note.*)
    }
}
