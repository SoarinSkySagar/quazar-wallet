	.attribute	4, 16
	.attribute	5, "rv32i2p1_c2p0_zmmul1p0"
	.file	"main.c"
	.section	.text._start,"ax",@progbits
	.globl	_start                          # -- Begin function _start
	.p2align	1
	.type	_start,@function
_start:                                 # @_start
# %bb.0:
	#APP
	lui	sp, 1
	j	main

	#NO_APP
.Lfunc_end0:
	.size	_start, .Lfunc_end0-_start
                                        # -- End function
	.section	.text.main,"ax",@progbits
	.globl	main                            # -- Begin function main
	.p2align	1
	.type	main,@function
main:                                   # @main
# %bb.0:
	addi	sp, sp, -96
	sw	ra, 92(sp)                      # 4-byte Folded Spill
	sw	s0, 88(sp)                      # 4-byte Folded Spill
	sw	s1, 84(sp)                      # 4-byte Folded Spill
	li	a1, 0
	addi	ra, sp, 80
	lui	a5, %hi(st)
	addi	a5, a5, %lo(st)
	li	a3, 50
	lui	a0, %hi(P4)
	addi	a0, a0, %lo(P4)
	addi	t1, sp, 40
	addi	a2, a5, 80
	sw	a2, 4(sp)                       # 4-byte Folded Spill
	addi	a0, a0, 5
	sw	a0, 8(sp)                       # 4-byte Folded Spill
.LBB1_1:                                # =>This Loop Header: Depth=1
                                        #     Child Loop BB1_3 Depth 2
                                        #       Child Loop BB1_4 Depth 3
                                        #       Child Loop BB1_6 Depth 3
                                        #       Child Loop BB1_8 Depth 3
                                        #       Child Loop BB1_15 Depth 3
                                        #         Child Loop BB1_16 Depth 4
                                        #         Child Loop BB1_18 Depth 4
                                        #     Child Loop BB1_22 Depth 2
	#APP
	mv	a0, a6
	#NO_APP
	slli	a2, a1, 2
	add	a2, a2, a5
	addi	a1, a1, 1
	sw	a0, 0(a2)
	bne	a1, a3, .LBB1_1
# %bb.2:                                #   in Loop: Header=BB1_1 Depth=1
	li	s0, 0
.LBB1_3:                                #   Parent Loop BB1_1 Depth=1
                                        # =>  This Loop Header: Depth=2
                                        #       Child Loop BB1_4 Depth 3
                                        #       Child Loop BB1_6 Depth 3
                                        #       Child Loop BB1_8 Depth 3
                                        #       Child Loop BB1_15 Depth 3
                                        #         Child Loop BB1_16 Depth 4
                                        #         Child Loop BB1_18 Depth 4
	sw	s0, 0(sp)                       # 4-byte Folded Spill
	addi	a1, sp, 40
	lw	a2, 4(sp)                       # 4-byte Folded Reload
.LBB1_4:                                #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Inner Loop Header: Depth=3
	lw	t0, -80(a2)
	lw	a5, -76(a2)
	lw	t2, -40(a2)
	lw	s0, -36(a2)
	lw	a0, 44(a2)
	lw	a3, 0(a2)
	lw	a4, 4(a2)
	lw	s1, 40(a2)
	xor	s0, s0, a5
	xor	t0, t2, t0
	xor	a0, a0, a4
	xor	a3, a3, s1
	lw	a4, 80(a2)
	lw	s1, 84(a2)
	xor	a0, a0, s0
	xor	a3, t0, a3
	xor	a3, a3, a4
	xor	a0, a0, s1
	sw	a3, 0(a1)
	sw	a0, 4(a1)
	addi	a1, a1, 8
	addi	a2, a2, 8
	bne	a1, ra, .LBB1_4
# %bb.5:                                #   in Loop: Header=BB1_3 Depth=2
	lw	ra, 4(sp)                       # 4-byte Folded Reload
	lui	a4, %hi(P1)
	addi	a4, a4, %lo(P1)
	lui	s0, %hi(P4)
	addi	s0, s0, %lo(P4)
.LBB1_6:                                #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Inner Loop Header: Depth=3
	lbu	a0, 0(s0)
	lbu	a1, 0(a4)
	slli	a0, a0, 3
	slli	a1, a1, 3
	add	a0, a0, t1
	add	a1, a1, t1
	lw	t2, 0(a0)
	lw	t0, 4(a0)
	lw	a2, 0(a1)
	lw	a1, 4(a1)
	lw	a0, -80(ra)
	sw	a0, 36(sp)                      # 4-byte Folded Spill
	lw	a0, -76(ra)
	sw	a0, 28(sp)                      # 4-byte Folded Spill
	lw	a0, -40(ra)
	sw	a0, 32(sp)                      # 4-byte Folded Spill
	lw	a0, -36(ra)
	sw	a0, 24(sp)                      # 4-byte Folded Spill
	srli	a0, a2, 31
	slli	a3, a1, 1
	srli	a1, a1, 31
	slli	a2, a2, 1
	or	a3, a3, a0
	or	a1, a1, a2
	lw	a0, 0(ra)
	sw	a0, 20(sp)                      # 4-byte Folded Spill
	lw	a0, 4(ra)
	sw	a0, 12(sp)                      # 4-byte Folded Spill
	lw	a0, 40(ra)
	sw	a0, 16(sp)                      # 4-byte Folded Spill
	lw	a5, 44(ra)
	xor	a1, a1, t2
	xor	a3, a3, t0
	lw	a2, 80(ra)
	lw	a0, 84(ra)
	lw	s1, 28(sp)                      # 4-byte Folded Reload
	xor	t0, a3, s1
	lw	s1, 24(sp)                      # 4-byte Folded Reload
	xor	t2, s1, a3
	lw	s1, 12(sp)                      # 4-byte Folded Reload
	xor	s1, s1, a3
	sw	s1, 12(sp)                      # 4-byte Folded Spill
	xor	a5, a5, a3
	sw	a5, 24(sp)                      # 4-byte Folded Spill
	xor	a0, a0, a3
	sw	a0, 28(sp)                      # 4-byte Folded Spill
	lw	a3, 36(sp)                      # 4-byte Folded Reload
	xor	a3, a3, a1
	lw	a0, 32(sp)                      # 4-byte Folded Reload
	xor	a0, a0, a1
	lw	a5, 20(sp)                      # 4-byte Folded Reload
	xor	a5, a5, a1
	lw	s1, 16(sp)                      # 4-byte Folded Reload
	xor	s1, s1, a1
	xor	a1, a1, a2
	sw	a3, -80(ra)
	sw	t0, -76(ra)
	sw	a0, -40(ra)
	sw	t2, -36(ra)
	addi	s0, s0, 1
	addi	a4, a4, 1
	sw	a5, 0(ra)
	lw	a0, 12(sp)                      # 4-byte Folded Reload
	sw	a0, 4(ra)
	sw	s1, 40(ra)
	lw	a0, 24(sp)                      # 4-byte Folded Reload
	sw	a0, 44(ra)
	sw	a1, 80(ra)
	lw	a0, 28(sp)                      # 4-byte Folded Reload
	sw	a0, 84(ra)
	addi	ra, ra, 8
	lw	a0, 8(sp)                       # 4-byte Folded Reload
	bne	s0, a0, .LBB1_6
# %bb.7:                                #   in Loop: Header=BB1_3 Depth=2
	lui	a5, %hi(st)
	addi	a5, a5, %lo(st)
	lw	a3, 8(a5)
	lw	s1, 12(a5)
	lui	a4, %hi(PILN)
	addi	a4, a4, %lo(PILN)
	lui	s0, %hi(ROTC)
	addi	s0, s0, %lo(ROTC)
.LBB1_8:                                #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Inner Loop Header: Depth=3
	lbu	a0, 0(a4)
	lbu	t0, 0(s0)
	slli	a0, a0, 3
	add	a1, a5, a0
	lw	a0, 0(a1)
	sw	a0, 36(sp)                      # 4-byte Folded Spill
	lw	a0, 4(a1)
	sw	a0, 32(sp)                      # 4-byte Folded Spill
	addi	ra, t0, -32
	sll	a0, a3, t0
	sw	a0, 28(sp)                      # 4-byte Folded Spill
	bgez	ra, .LBB1_10
# %bb.9:                                #   in Loop: Header=BB1_8 Depth=3
	sll	a5, s1, t0
	srli	a2, a3, 1
	not	a0, t0
	srl	a0, a2, a0
	or	a0, a0, a5
.LBB1_10:                               #   in Loop: Header=BB1_8 Depth=3
	sw	a0, 24(sp)                      # 4-byte Folded Spill
	neg	t2, t0
	li	a0, 32
	sub	a2, a0, t0
	srl	a5, s1, t2
	bltz	a2, .LBB1_12
# %bb.11:                               #   in Loop: Header=BB1_8 Depth=3
	mv	a3, a5
	j	.LBB1_13
.LBB1_12:                               #   in Loop: Header=BB1_8 Depth=3
	li	a0, 64
	sub	a0, a0, t0
	srl	a3, a3, t2
	not	a0, a0
	slli	s1, s1, 1
	sll	a0, s1, a0
	or	a3, a3, a0
.LBB1_13:                               #   in Loop: Header=BB1_8 Depth=3
	srai	a0, ra, 31
	srai	s1, a2, 31
	addi	s0, s0, 1
	lw	a2, 28(sp)                      # 4-byte Folded Reload
	and	a0, a0, a2
	lui	a2, %hi(ROTC)
	addi	a2, a2, %lo(ROTC)
	addi	a2, a2, 24
	and	s1, s1, a5
	lw	a5, 24(sp)                      # 4-byte Folded Reload
	or	s1, s1, a5
	or	a0, a0, a3
	sw	a0, 0(a1)
	sw	s1, 4(a1)
	addi	a4, a4, 1
	lw	a3, 36(sp)                      # 4-byte Folded Reload
	lw	s1, 32(sp)                      # 4-byte Folded Reload
	lui	a5, %hi(st)
	addi	a5, a5, %lo(st)
	bne	s0, a2, .LBB1_8
# %bb.14:                               #   in Loop: Header=BB1_3 Depth=2
	li	a2, 0
	li	a1, 0
	mv	t2, a5
.LBB1_15:                               #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Loop Header: Depth=3
                                        #         Child Loop BB1_16 Depth 4
                                        #         Child Loop BB1_18 Depth 4
	sw	a1, 32(sp)                      # 4-byte Folded Spill
	li	a0, 40
	sw	a2, 36(sp)                      # 4-byte Folded Spill
	mul	a0, a2, a0
	add	a0, a0, a5
	addi	a3, a0, 40
	addi	a1, sp, 40
	mv	a2, t2
	addi	a4, sp, 80
.LBB1_16:                               #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        #       Parent Loop BB1_15 Depth=3
                                        # =>      This Inner Loop Header: Depth=4
	lw	a0, 0(a2)
	lw	s0, 4(a2)
	sw	a0, 0(a1)
	sw	s0, 4(a1)
	addi	a1, a1, 8
	addi	a2, a2, 8
	bne	a1, a4, .LBB1_16
# %bb.17:                               #   in Loop: Header=BB1_15 Depth=3
	lui	a1, %hi(P1)
	addi	a1, a1, %lo(P1)
	lui	a2, %hi(P2)
	addi	a2, a2, %lo(P2)
	mv	s0, t2
.LBB1_18:                               #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        #       Parent Loop BB1_15 Depth=3
                                        # =>      This Inner Loop Header: Depth=4
	lbu	a0, 0(a1)
	lbu	a4, 0(a2)
	slli	a0, a0, 3
	slli	a4, a4, 3
	add	a0, a0, t1
	add	a4, a4, t1
	lw	s1, 0(a0)
	lw	a0, 4(a0)
	lw	a5, 0(a4)
	lw	ra, 0(s0)
	lw	t0, 4(s0)
	lw	a4, 4(a4)
	not	s1, s1
	and	a5, a5, s1
	not	a0, a0
	and	a0, a0, a4
	xor	a0, t0, a0
	xor	a4, ra, a5
	sw	a4, 0(s0)
	sw	a0, 4(s0)
	addi	s0, s0, 8
	addi	a2, a2, 1
	addi	a1, a1, 1
	bne	s0, a3, .LBB1_18
# %bb.19:                               #   in Loop: Header=BB1_15 Depth=3
	lw	a3, 32(sp)                      # 4-byte Folded Reload
	addi	a1, a3, 5
	addi	t2, t2, 40
	lw	a2, 36(sp)                      # 4-byte Folded Reload
	addi	a2, a2, 1
	lui	a5, %hi(st)
	addi	a5, a5, %lo(st)
	li	a0, 20
	bltu	a3, a0, .LBB1_15
# %bb.20:                               #   in Loop: Header=BB1_3 Depth=2
	lw	s0, 0(sp)                       # 4-byte Folded Reload
	slli	a0, s0, 2
	lui	s1, %hi(st)
	lw	a1, %lo(st)(s1)
	lw	a2, %lo(st+4)(s1)
	lui	a3, %hi(RC_HI)
	addi	a3, a3, %lo(RC_HI)
	add	a3, a3, a0
	lui	a4, %hi(RC_LO)
	addi	a4, a4, %lo(RC_LO)
	add	a0, a0, a4
	lw	a3, 0(a3)
	lw	a0, 0(a0)
	addi	s0, s0, 1
	xor	a2, a2, a3
	xor	a0, a0, a1
	sw	a0, %lo(st)(s1)
	sw	a2, %lo(st+4)(s1)
	addi	ra, sp, 80
	li	a0, 24
	bne	s0, a0, .LBB1_3
# %bb.21:                               #   in Loop: Header=BB1_1 Depth=1
	mv	a1, a5
.LBB1_22:                               #   Parent Loop BB1_1 Depth=1
                                        # =>  This Inner Loop Header: Depth=2
	lw	a0, 0(a1)
	#APP
	mv	a7, a0
	#NO_APP
	addi	a1, a1, 4
	addi	a0, a5, 200
	bne	a1, a0, .LBB1_22
# %bb.23:                               #   in Loop: Header=BB1_1 Depth=1
	li	a1, 0
	li	a3, 50
	j	.LBB1_1
.Lfunc_end1:
	.size	main, .Lfunc_end1-main
                                        # -- End function
	.type	st,@object                      # @st
	.section	.bss.st,"aw",@nobits
	.p2align	3, 0x0
st:
	.zero	200
	.size	st, 200

	.type	P4,@object                      # @P4
	.section	.rodata.P4,"a",@progbits
P4:
	.ascii	"\004\000\001\002\003"
	.size	P4, 5

	.type	P1,@object                      # @P1
	.section	.rodata.str1.1,"aMS",@progbits,1
P1:
	.asciz	"\001\002\003\004"
	.size	P1, 5

	.type	PILN,@object                    # @PILN
	.section	.rodata.PILN,"a",@progbits
PILN:
	.ascii	"\n\007\013\021\022\003\005\020\b\025\030\004\017\027\023\r\f\002\024\016\026\t\006\001"
	.size	PILN, 24

	.type	ROTC,@object                    # @ROTC
	.section	.rodata.ROTC,"a",@progbits
ROTC:
	.ascii	"\001\003\006\n\017\025\034$-7\002\016\033)8\b\031+>\022'=\024,"
	.size	ROTC, 24

	.type	P2,@object                      # @P2
	.section	.rodata.P2,"a",@progbits
P2:
	.ascii	"\002\003\004\000\001"
	.size	P2, 5

	.type	RC_HI,@object                   # @RC_HI
	.section	.rodata.RC_HI,"a",@progbits
	.p2align	2, 0x0
RC_HI:
	.word	0                               # 0x0
	.word	0                               # 0x0
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	0                               # 0x0
	.word	0                               # 0x0
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	0                               # 0x0
	.word	0                               # 0x0
	.word	0                               # 0x0
	.word	0                               # 0x0
	.word	0                               # 0x0
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	0                               # 0x0
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	2147483648                      # 0x80000000
	.word	0                               # 0x0
	.word	2147483648                      # 0x80000000
	.size	RC_HI, 96

	.type	RC_LO,@object                   # @RC_LO
	.section	.rodata.RC_LO,"a",@progbits
	.p2align	2, 0x0
RC_LO:
	.word	1                               # 0x1
	.word	32898                           # 0x8082
	.word	32906                           # 0x808a
	.word	2147516416                      # 0x80008000
	.word	32907                           # 0x808b
	.word	2147483649                      # 0x80000001
	.word	2147516545                      # 0x80008081
	.word	32777                           # 0x8009
	.word	138                             # 0x8a
	.word	136                             # 0x88
	.word	2147516425                      # 0x80008009
	.word	2147483658                      # 0x8000000a
	.word	2147516555                      # 0x8000808b
	.word	139                             # 0x8b
	.word	32905                           # 0x8089
	.word	32771                           # 0x8003
	.word	32770                           # 0x8002
	.word	128                             # 0x80
	.word	32778                           # 0x800a
	.word	2147483658                      # 0x8000000a
	.word	2147516545                      # 0x80008081
	.word	32896                           # 0x8080
	.word	2147483649                      # 0x80000001
	.word	2147516424                      # 0x80008008
	.size	RC_LO, 96

	.ident	"clang version 20.1.2 (https://github.com/ziglang/zig-bootstrap 7ef74e656cf8ddbd6bf891a8475892aa1afa6891)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
