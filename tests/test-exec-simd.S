/*
 * Check V0 through V31 at exec entry before libc can touch them.
 *
 * Copyright 2026 elfuse contributors
 * SPDX-License-Identifier: Apache-2.0
 */

.text
.global _start
_start:
    ldr x0, [sp]
    cmp x0, #2
    b.eq check

    /* execve(argv[0], {argv[0], argv[0], NULL}, NULL) */
    ldr x0, [sp, #8]
    sub sp, sp, #32
    stp x0, x0, [sp]
    str xzr, [sp, #16]
    mov x1, sp
    mov x2, xzr
    mov x8, #221
    .irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,\
            16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
        movi v\n\().16b, #0x5a
    .endr
    svc #0
    mov w0, #1
    b done

check:
    /* Exit with the largest byte of the union of all vector registers. */
    .irp n, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,\
            16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
        orr v0.16b, v0.16b, v\n\().16b
    .endr
    umaxv b0, v0.16b
    umov w0, v0.b[0]
done:
    mov x8, #93
    svc #0
