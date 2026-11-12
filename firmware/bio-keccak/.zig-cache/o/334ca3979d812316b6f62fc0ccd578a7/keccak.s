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
	addi	sp, sp, -112
	sw	ra, 108(sp)                     # 4-byte Folded Spill
	sw	s0, 104(sp)                     # 4-byte Folded Spill
	sw	s1, 100(sp)                     # 4-byte Folded Spill
	li	a0, 0
	lui	a5, %hi(state)
	addi	a5, a5, %lo(state)
	addi	ra, sp, 96
	li	a3, 50
	lui	a1, %hi(P4)
	addi	a1, a1, %lo(P4)
	addi	t1, sp, 56
	#APP
	#NO_APP
	addi	a1, a1, 20
	sw	a1, 20(sp)                      # 4-byte Folded Spill
	addi	a1, a5, 80
	sw	a1, 16(sp)                      # 4-byte Folded Spill
	addi	a4, a5, 200
	sw	a5, 52(sp)                      # 4-byte Folded Spill
	sw	a4, 8(sp)                       # 4-byte Folded Spill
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
	mv	a1, a6
	#NO_APP
	slli	a2, a0, 2
	add	a2, a2, a5
	addi	a0, a0, 1
	sw	a1, 0(a2)
	bne	a0, a3, .LBB1_1
# %bb.2:                                #   in Loop: Header=BB1_1 Depth=1
	li	s1, 0
.LBB1_3:                                #   Parent Loop BB1_1 Depth=1
                                        # =>  This Loop Header: Depth=2
                                        #       Child Loop BB1_4 Depth 3
                                        #       Child Loop BB1_6 Depth 3
                                        #       Child Loop BB1_8 Depth 3
                                        #       Child Loop BB1_15 Depth 3
                                        #         Child Loop BB1_16 Depth 4
                                        #         Child Loop BB1_18 Depth 4
	sw	s1, 12(sp)                      # 4-byte Folded Spill
	addi	a0, sp, 56
	lw	a2, 16(sp)                      # 4-byte Folded Reload
.LBB1_4:                                #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Inner Loop Header: Depth=3
	lw	a3, -80(a2)
	lw	a5, -76(a2)
	lw	s1, -40(a2)
	lw	s0, -36(a2)
	lw	a1, 0(a2)
	lw	t0, 4(a2)
	lw	a4, 40(a2)
	xor	t2, s1, a3
	lw	s1, 44(a2)
	xor	s0, s0, a5
	xor	a1, a1, a4
	lw	a4, 80(a2)
	lw	a3, 84(a2)
	xor	s1, t0, s1
	xor	a1, t2, a1
	xor	s0, s0, s1
	xor	a3, a3, s0
	xor	a1, a1, a4
	sw	a1, 0(a0)
	sw	a3, 4(a0)
	addi	a0, a0, 8
	addi	a2, a2, 8
	bne	a0, ra, .LBB1_4
# %bb.5:                                #   in Loop: Header=BB1_3 Depth=2
	lw	ra, 16(sp)                      # 4-byte Folded Reload
	lui	a5, %hi(P1)
	addi	a5, a5, %lo(P1)
	lui	s0, %hi(P4)
	addi	s0, s0, %lo(P4)
.LBB1_6:                                #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Inner Loop Header: Depth=3
	lw	a0, 0(s0)
	lw	a1, 0(a5)
	slli	a0, a0, 3
	slli	a1, a1, 3
	add	a0, a0, t1
	add	a1, a1, t1
	lw	t2, 0(a0)
	lw	a2, 4(a0)
	lw	a0, 0(a1)
	lw	a4, 4(a1)
	lw	a1, -80(ra)
	sw	a1, 48(sp)                      # 4-byte Folded Spill
	lw	a1, -76(ra)
	sw	a1, 40(sp)                      # 4-byte Folded Spill
	lw	a1, -40(ra)
	sw	a1, 44(sp)                      # 4-byte Folded Spill
	lw	a1, -36(ra)
	sw	a1, 36(sp)                      # 4-byte Folded Spill
	srli	a3, a0, 31
	slli	a1, a4, 1
	srli	a4, a4, 31
	slli	a0, a0, 1
	or	a1, a1, a3
	or	a4, a4, a0
	lw	a0, 0(ra)
	sw	a0, 32(sp)                      # 4-byte Folded Spill
	lw	a0, 4(ra)
	sw	a0, 24(sp)                      # 4-byte Folded Spill
	lw	a0, 40(ra)
	sw	a0, 28(sp)                      # 4-byte Folded Spill
	lw	t0, 44(ra)
	xor	a4, a4, t2
	xor	a1, a1, a2
	lw	a2, 80(ra)
	lw	a0, 84(ra)
	lw	a3, 40(sp)                      # 4-byte Folded Reload
	xor	a3, a3, a1
	lw	s1, 36(sp)                      # 4-byte Folded Reload
	xor	t2, s1, a1
	lw	s1, 24(sp)                      # 4-byte Folded Reload
	xor	s1, s1, a1
	sw	s1, 24(sp)                      # 4-byte Folded Spill
	xor	s1, t0, a1
	sw	s1, 36(sp)                      # 4-byte Folded Spill
	xor	a0, a0, a1
	sw	a0, 40(sp)                      # 4-byte Folded Spill
	lw	a1, 48(sp)                      # 4-byte Folded Reload
	xor	a1, a1, a4
	lw	a0, 44(sp)                      # 4-byte Folded Reload
	xor	a0, a0, a4
	lw	s1, 32(sp)                      # 4-byte Folded Reload
	xor	t0, s1, a4
	lw	s1, 28(sp)                      # 4-byte Folded Reload
	xor	s1, s1, a4
	xor	a2, a2, a4
	sw	a1, -80(ra)
	sw	a3, -76(ra)
	sw	a0, -40(ra)
	sw	t2, -36(ra)
	addi	s0, s0, 4
	addi	a5, a5, 4
	sw	t0, 0(ra)
	lw	a0, 24(sp)                      # 4-byte Folded Reload
	sw	a0, 4(ra)
	sw	s1, 40(ra)
	lw	a0, 36(sp)                      # 4-byte Folded Reload
	sw	a0, 44(ra)
	sw	a2, 80(ra)
	lw	a0, 40(sp)                      # 4-byte Folded Reload
	sw	a0, 84(ra)
	addi	ra, ra, 8
	lw	a0, 20(sp)                      # 4-byte Folded Reload
	bne	s0, a0, .LBB1_6
# %bb.7:                                #   in Loop: Header=BB1_3 Depth=2
	lw	a5, 52(sp)                      # 4-byte Folded Reload
	lw	a3, 8(a5)
	lw	s1, 12(a5)
	lui	a4, %hi(PILN)
	addi	a4, a4, %lo(PILN)
	lui	s0, %hi(ROTC)
	addi	s0, s0, %lo(ROTC)
.LBB1_8:                                #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Inner Loop Header: Depth=3
	lw	a0, 0(a4)
	lw	t0, 0(s0)
	slli	a0, a0, 3
	add	a0, a0, a5
	lw	a1, 0(a0)
	sw	a1, 48(sp)                      # 4-byte Folded Spill
	lw	a1, 4(a0)
	sw	a1, 44(sp)                      # 4-byte Folded Spill
	addi	ra, t0, -32
	sll	a1, a3, t0
	sw	a1, 40(sp)                      # 4-byte Folded Spill
	bgez	ra, .LBB1_10
# %bb.9:                                #   in Loop: Header=BB1_8 Depth=3
	sll	a5, s1, t0
	srli	a2, a3, 1
	not	a1, t0
	srl	a1, a2, a1
	or	a1, a1, a5
.LBB1_10:                               #   in Loop: Header=BB1_8 Depth=3
	sw	a1, 36(sp)                      # 4-byte Folded Spill
	neg	t2, t0
	li	a1, 32
	sub	a2, a1, t0
	srl	a1, s1, t2
	bltz	a2, .LBB1_12
# %bb.11:                               #   in Loop: Header=BB1_8 Depth=3
	mv	a3, a1
	mv	a5, a1
	j	.LBB1_13
.LBB1_12:                               #   in Loop: Header=BB1_8 Depth=3
	mv	a5, a1
	li	a1, 64
	sub	a1, a1, t0
	srl	a3, a3, t2
	not	a1, a1
	slli	s1, s1, 1
	sll	a1, s1, a1
	or	a3, a3, a1
.LBB1_13:                               #   in Loop: Header=BB1_8 Depth=3
	srai	a1, ra, 31
	srai	s1, a2, 31
	addi	s0, s0, 4
	lw	a2, 40(sp)                      # 4-byte Folded Reload
	and	a1, a1, a2
	lui	a2, %hi(ROTC)
	addi	a2, a2, %lo(ROTC)
	addi	a2, a2, 96
	and	s1, s1, a5
	lw	a5, 36(sp)                      # 4-byte Folded Reload
	or	s1, s1, a5
	or	a1, a1, a3
	sw	a1, 0(a0)
	sw	s1, 4(a0)
	addi	a4, a4, 4
	lw	a3, 48(sp)                      # 4-byte Folded Reload
	lw	s1, 44(sp)                      # 4-byte Folded Reload
	lw	a5, 52(sp)                      # 4-byte Folded Reload
	bne	s0, a2, .LBB1_8
# %bb.14:                               #   in Loop: Header=BB1_3 Depth=2
	li	a2, 0
	li	a0, 0
	mv	t2, a5
.LBB1_15:                               #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        # =>    This Loop Header: Depth=3
                                        #         Child Loop BB1_16 Depth 4
                                        #         Child Loop BB1_18 Depth 4
	sw	a0, 44(sp)                      # 4-byte Folded Spill
	li	a0, 40
	sw	a2, 48(sp)                      # 4-byte Folded Spill
	mul	a0, a2, a0
	add	a0, a0, a5
	addi	a3, a0, 40
	addi	a0, sp, 56
	mv	a2, t2
	addi	a4, sp, 96
.LBB1_16:                               #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        #       Parent Loop BB1_15 Depth=3
                                        # =>      This Inner Loop Header: Depth=4
	lw	a1, 0(a2)
	lw	s0, 4(a2)
	sw	a1, 0(a0)
	sw	s0, 4(a0)
	addi	a0, a0, 8
	addi	a2, a2, 8
	bne	a0, a4, .LBB1_16
# %bb.17:                               #   in Loop: Header=BB1_15 Depth=3
	lui	a0, %hi(P1)
	addi	a0, a0, %lo(P1)
	lui	a2, %hi(P2)
	addi	a2, a2, %lo(P2)
	mv	s0, t2
.LBB1_18:                               #   Parent Loop BB1_1 Depth=1
                                        #     Parent Loop BB1_3 Depth=2
                                        #       Parent Loop BB1_15 Depth=3
                                        # =>      This Inner Loop Header: Depth=4
	lw	a1, 0(a0)
	lw	a4, 0(a2)
	slli	a1, a1, 3
	slli	a4, a4, 3
	add	a1, a1, t1
	add	a4, a4, t1
	lw	s1, 0(a1)
	lw	a1, 4(a1)
	lw	a5, 0(a4)
	lw	ra, 0(s0)
	lw	t0, 4(s0)
	lw	a4, 4(a4)
	not	s1, s1
	and	a5, a5, s1
	not	a1, a1
	and	a1, a1, a4
	xor	a1, t0, a1
	xor	a4, ra, a5
	sw	a4, 0(s0)
	sw	a1, 4(s0)
	addi	s0, s0, 8
	addi	a2, a2, 4
	addi	a0, a0, 4
	bne	s0, a3, .LBB1_18
# %bb.19:                               #   in Loop: Header=BB1_15 Depth=3
	lw	a3, 44(sp)                      # 4-byte Folded Reload
	addi	a0, a3, 5
	addi	t2, t2, 40
	lw	a2, 48(sp)                      # 4-byte Folded Reload
	addi	a2, a2, 1
	lw	a5, 52(sp)                      # 4-byte Folded Reload
	li	a1, 20
	bltu	a3, a1, .LBB1_15
# %bb.20:                               #   in Loop: Header=BB1_3 Depth=2
	lw	s1, 12(sp)                      # 4-byte Folded Reload
	slli	a0, s1, 2
	lw	a1, 0(a5)
	lw	a2, 4(a5)
	lui	a3, %hi(RC_HI)
	addi	a3, a3, %lo(RC_HI)
	add	a3, a3, a0
	lui	a4, %hi(RC_LO)
	addi	a4, a4, %lo(RC_LO)
	add	a0, a0, a4
	lw	a3, 0(a3)
	lw	a0, 0(a0)
	addi	s1, s1, 1
	xor	a2, a2, a3
	xor	a0, a0, a1
	sw	a0, 0(a5)
	sw	a2, 4(a5)
	addi	ra, sp, 96
	li	a0, 24
	bne	s1, a0, .LBB1_3
# %bb.21:                               #   in Loop: Header=BB1_1 Depth=1
	mv	a0, a5
	lw	a4, 8(sp)                       # 4-byte Folded Reload
.LBB1_22:                               #   Parent Loop BB1_1 Depth=1
                                        # =>  This Inner Loop Header: Depth=2
	lw	a1, 0(a0)
	#APP
	mv	a7, a1
	#NO_APP
	addi	a0, a0, 4
	bne	a0, a4, .LBB1_22
# %bb.23:                               #   in Loop: Header=BB1_1 Depth=1
	li	a0, 0
	li	a3, 50
	j	.LBB1_1
.Lfunc_end1:
	.size	main, .Lfunc_end1-main
                                        # -- End function
	.type	state,@object                   # @state
	.section	.bss.state,"aw",@nobits
	.p2align	3, 0x0
state:
	.zero	200
	.size	state, 200

	.type	P4,@object                      # @P4
	.section	.rodata.P4,"a",@progbits
	.p2align	2, 0x0
P4:
	.word	4                               # 0x4
	.word	0                               # 0x0
	.word	1                               # 0x1
	.word	2                               # 0x2
	.word	3                               # 0x3
	.size	P4, 20

	.type	P1,@object                      # @P1
	.section	.rodata.str4.4,"aMS",@progbits,4
	.p2align	2, 0x0
P1:
	.word	1                               # 0x1
	.word	2                               # 0x2
	.word	3                               # 0x3
	.word	4                               # 0x4
	.word	0                               # 0x0
	.size	P1, 20

	.type	PILN,@object                    # @PILN
	.section	.rodata.PILN,"a",@progbits
	.p2align	2, 0x0
PILN:
	.word	10                              # 0xa
	.word	7                               # 0x7
	.word	11                              # 0xb
	.word	17                              # 0x11
	.word	18                              # 0x12
	.word	3                               # 0x3
	.word	5                               # 0x5
	.word	16                              # 0x10
	.word	8                               # 0x8
	.word	21                              # 0x15
	.word	24                              # 0x18
	.word	4                               # 0x4
	.word	15                              # 0xf
	.word	23                              # 0x17
	.word	19                              # 0x13
	.word	13                              # 0xd
	.word	12                              # 0xc
	.word	2                               # 0x2
	.word	20                              # 0x14
	.word	14                              # 0xe
	.word	22                              # 0x16
	.word	9                               # 0x9
	.word	6                               # 0x6
	.word	1                               # 0x1
	.size	PILN, 96

	.type	ROTC,@object                    # @ROTC
	.section	.rodata.ROTC,"a",@progbits
	.p2align	2, 0x0
ROTC:
	.word	1                               # 0x1
	.word	3                               # 0x3
	.word	6                               # 0x6
	.word	10                              # 0xa
	.word	15                              # 0xf
	.word	21                              # 0x15
	.word	28                              # 0x1c
	.word	36                              # 0x24
	.word	45                              # 0x2d
	.word	55                              # 0x37
	.word	2                               # 0x2
	.word	14                              # 0xe
	.word	27                              # 0x1b
	.word	41                              # 0x29
	.word	56                              # 0x38
	.word	8                               # 0x8
	.word	25                              # 0x19
	.word	43                              # 0x2b
	.word	62                              # 0x3e
	.word	18                              # 0x12
	.word	39                              # 0x27
	.word	61                              # 0x3d
	.word	20                              # 0x14
	.word	44                              # 0x2c
	.size	ROTC, 96

	.type	P2,@object                      # @P2
	.section	.rodata.P2,"a",@progbits
	.p2align	2, 0x0
P2:
	.word	2                               # 0x2
	.word	3                               # 0x3
	.word	4                               # 0x4
	.word	0                               # 0x0
	.word	1                               # 0x1
	.size	P2, 20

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
	.addrsig_sym state
