ENTRY(_start)
OUTPUT_ARCH(riscv)

VIRT_OFFSET = 0xFFFFFFC000000000;
PHYS_BASE   = 0x80200000;

SECTIONS
{
    . = PHYS_BASE;

    .text.boot ALIGN(4096) : AT(PHYS_BASE) {
        KEEP(*(.text.boot))
        . = ALIGN(4096);
    }

    . = VIRT_OFFSET + .;
    __kernel_start = VIRT_OFFSET + PHYS_BASE;

    .text ALIGN(4096) : AT(ADDR(.text) - VIRT_OFFSET) {
        *(.text .text.*)
    }

    .rodata ALIGN(4096) : AT(ADDR(.rodata) - VIRT_OFFSET) {
        *(.rodata .rodata.*)
    }

    . = ALIGN(4096);
    __kernel_rx_end = .;

    .boot_stack ALIGN(4096) (NOLOAD) : AT(ADDR(.boot_stack) - VIRT_OFFSET) {
        __boot_stack_guard = .;
        . += 4096;
        __boot_stack_bottom = .;
        . += 0x40000; /* 256 KiB boot stack */
        __boot_stack_top = .;
    }

    .data ALIGN(4096) : AT(ADDR(.data) - VIRT_OFFSET) {
        *(.data .data.*)
    }

    .bss ALIGN(4096) (NOLOAD) : AT(ADDR(.bss) - VIRT_OFFSET) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    }

    . = ALIGN(4096);
    __kernel_end = .;

    /DISCARD/ : {
        *(.comment)
        *(.eh_frame)
    }
}

ASSERT((__kernel_end - VIRT_OFFSET) <= 0x80A00000, "Kernel image exceeds 8 MiB static W^X L0 window")
