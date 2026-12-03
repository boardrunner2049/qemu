/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.cpu cortex-m4
.thumb
.section .text,"ax"
.word 0x20010000
.word reset
.word fail
.word fault
.word fail,fail,fault
.rept 9
.word fail
.endr
.global reset
.thumb_func
reset:
    /* Enable UsageFault delivery before branching with Thumb cleared. */
    ldr r0,=0xe000ed24
    ldr r1,=0x40000
    str r1,[r0]
    dsb
    isb
    movs r4,#2
    adr r0,first
    orr r0,r0,#1
    bx r0
.thumb_func
first:
    adds r4,#3
    adr r0,second
    orr r0,r0,#1
    bx r0
.thumb_func
second:
    cmp r4,#5
    bne fail
    adr r0,bad_target
    bic r0,r0,#1
    bx r0
.balign 4
bad_target:
    b fail
.thumb_func
fault:
    ldr r0,[sp,#24]
    adr r1,bad_target
    /* Verify the stacked fault PC and CFSR.INVSTATE. */
    cmp r0,r1
    bne fail
    ldr r0,=0xe000ed28
    ldr r0,[r0]
    tst r0,#0x20000
    beq fail
    adr r0,handler_target
    orr r0,r0,#1
    bx r0
.balign 4
handler_target:
    bl handler_call
    adr r1,ok
    b report
.thumb_func
fail:
    adr r1,bad
report:
    movs r0,#4
    bkpt #0xab
    ldr r1,=0x20026
    movs r0,#0x18
    bkpt #0xab
.balign 4
ok: .asciz "scopt-lookup-state-pass\n"
.balign 4
bad: .asciz "scopt-lookup-state-fail\n"

.balign 1024
.thumb_func
handler_call:
    bx lr
