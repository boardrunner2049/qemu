/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Execute a TB across a page boundary in MPS2 SSRAM. Change the instruction
 * on its second page and enter again at the same PC via an indirect branch.
 */
.syntax unified
.cpu cortex-m3
.thumb
.text
.word 0x20001000
.word reset

.thumb_func
.global reset
reset:
    ldr r4, =target
    blx r4
    cmp r0, #1
    bne fail

    ldr r1, =patched
    ldr r0, =0x2002              /* movs r0, #2 */
    strh r0, [r1]
    dsb
    isb
    blx r4
    cmp r0, #2
    bne fail

    ldr r1, =success_status
    b finish
fail:
    ldr r1, =failure_status
finish:
    movs r0, #0x20               /* SYS_EXIT_EXTENDED */
    bkpt #0xab
.balign 4
success_status:
    .word 0x20026, 0
failure_status:
    .word 0x20026, 1
.ltorg

.org 4094
.thumb_func
target:
    nop
patched:
    movs r0, #1
    bx lr
