.syntax unified
.cpu cortex-m4
.thumb
.text
@ Two calls share a TB and scalar binding when SECOND=1.
@ Changing SECOND exercises TCG's constant check at the selected ordinal.
.word 0x20010000
.word reset
.thumb_func
.global reset
reset:
    ldr r0, =shift
    ldr r3, [r0]
    movs r4, #1
    lsls.w r1, r4, r3
    movs r5, #SECOND
    lsls.w r2, r5, r3
    adds r1, r1, r2
    cmp r1, #((1 + SECOND) * 8)
    bne fail
    ldr r1, =ok
    movs r0, #4
    bkpt #0xab
    ldr r1, =success
    movs r0, #0x20
    bkpt #0xab
fail:
    ldr r1, =failure
    movs r0, #0x20
    bkpt #0xab
.align 2
shift: .word 3
success: .word 0x20026,0
failure: .word 0x20026,1
ok: .asciz "PASS exact helper sites\n"
