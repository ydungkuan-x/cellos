ENTRY(_start)
OUTPUT_ARCH(aarch64)

VIRT_OFFSET = 0xFFFF000000000000;
PHYS_BASE   = 0x40080000;

SECTIONS
{
    . = VIRT_OFFSET + PHYS_BASE;
    __kernel_start = .;

    .text ALIGN(4096) : AT(ADDR(.text) - VIRT_OFFSET) {
        KEEP(*(.text.boot))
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

ASSERT((__kernel_end - VIRT_OFFSET) <= 0x40800000, "Kernel image exceeds 8 MiB static W^X L3 window")
