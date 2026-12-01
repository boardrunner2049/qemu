/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Warm an off-page public BL. Revoke instruction fetch on its destination.
 * The following call must take MemManage with the original target PC stacked.
 */
.syntax unified
.cpu cortex-m4
.thumb
.section .text,"ax"
.word 0x20002000
.word reset
.word fail
.word fail
.word memfault
.rept 11
.word fail
.endr

.global reset
.thumb_func
reset:
    movs r4, #4
    movs r5, #0
    movs r6, #0
    b source

.balign 1024
.thumb_func
source:
    bl target
    subs r4, #1
    bne source
    cmp r6, #0
    bne fail
    cmp r5, #4
    bne fail
    ldr r0, =0xe000ed24       /* SHCSR.MEMFAULTENA */
    ldr r1, =0x00010000
    str r1, [r0]
    ldr r0, =0xe000ed98       /* MPU_RNR, RBAR, RASR */
    movs r1, #0
    str r1, [r0]
    ldr r1, =target
    bic r1, r1, #1
    str r1, [r0,#4]
    ldr r1, =0x13000013       /* XN, AP full, size 1024, enable */
    str r1, [r0,#8]
    movs r1, #5               /* MPU_CTRL: enable with privileged background */
    str r1, [r0,#-4]
    dsb
    isb
    movs r6, #1
    movs r4, #1
    b source

.thumb_func
memfault:
    cmp r6, #1
    bne fail
    cmp r5, #4
    bne fail
    ldr r0, [sp,#24]
    ldr r1, =target
    bic r1, r1, #1
    cmp r0, r1
    bne fail
    ldr r0, =0xe000ed28       /* CFSR.IACCVIOL */
    ldr r1, [r0]
    tst r1, #1
    beq fail
    adr r1, pass_msg
    b report
.thumb_func
fail:
    adr r1, fail_msg
report:
    movs r0, #4               /* SYS_WRITE0 */
    bkpt 0xab
    movs r0, #0x18            /* SYS_EXIT */
    ldr r1, =0x20026
    bkpt 0xab
.balign 4
pass_msg: .asciz "direct-bl-mpu-pass\n"
.balign 4
fail_msg: .asciz "direct-bl-mpu-fail\n"
.ltorg
.balign 1024
.thumb_func
target:
    adds r5, #1
    bx lr

/* A replacement callee for tests of a redirect in the original target TB. */
.balign 1024
.thumb_func
replacement:
    adds r5, #1
    bx lr
