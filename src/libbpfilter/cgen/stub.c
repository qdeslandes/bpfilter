/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "cgen/stub.h"

#include <linux/bpf.h>
#include <linux/bpf_common.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/in.h> // NOLINT
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <endian.h>
#include <stddef.h>
#include <stdint.h>

#include <bpfilter/ctx.h>
#include <bpfilter/elfstub.h>
#include <bpfilter/flavor.h>
#include <bpfilter/helper.h>
#include <bpfilter/matcher.h>
#include <bpfilter/verdict.h>

#include "cgen/codegen.h"
#include "cgen/jmp.h"
#include "cgen/swich.h"
#include "filter.h"

#define _BF_LOW_EH_BITMASK                                                     \
    (BF_FLAGS(IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_FRAGMENT, IPPROTO_ESP, \
              IPPROTO_AH, IPPROTO_DSTOPTS))

// Fragment Offset field of the IPv4 header, after the flags
#define _BF_IPV4_FRAG_OFFSET_MASK 0x1fffU
// More Fragments flag of the IPv4 header
#define _BF_IPV4_MF 0x2000U

/**
 * @brief Generate code to drop the packet unless a condition is true.
 *
 * Emit `skip`, then the code to count the packet in the parser drop counter
 * and return the `DROP` verdict. `skip` jumps over this code: its offset is
 * set by this function.
 *
 * @param program Program to generate the code for. Can't be NULL.
 * @param skip Conditional jump taken to keep processing the packet.
 * @return 0 on success, or a negative errno value on failure.
 */
static int _bf_stub_parser_drop_unless(struct bf_codegen *program,
                                       struct bpf_insn skip)
{
    _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_get(program, skip);
    int ret_code;
    int r;

    assert(program);

    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
    EMIT_LOAD_COUNTERS_FD_FIXUP(program, BPF_REG_2);
    EMIT(program,
         BPF_MOV32_IMM(BPF_REG_3, bf_codegen_parser_drop_counter_idx(program)));
    EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_UPDATE_COUNTERS);

    r = program->runtime.ops->get_verdict(BF_VERDICT_DROP, &ret_code);
    if (r)
        return r;

    EMIT(program, BPF_MOV64_IMM(BPF_REG_0, ret_code));
    EMIT(program, BPF_EXIT_INSN());

    return 0;
}

/**
 * Generate stub to create a dynptr.
 *
 * @param program Program to generate the stub for. Must not be NULL.
 * @param arg_reg Register where the first argument to the dynptr creation
 *        function is located (SKB or xdp_md structure).
 * @param kfunc Name of the kfunc to use to create the dynamic pointer.
 * @return 0 on success, or negative errno value on error.
 */
static int _bf_stub_make_ctx_dynptr(struct bf_codegen *program, int arg_reg,
                                    const char *kfunc)
{
    int ret_code;
    int r;

    assert(program);
    assert(kfunc);

    // Call bpf_dynptr_from_xxx()
    if (arg_reg != BPF_REG_1)
        EMIT(program, BPF_MOV64_IMM(BPF_REG_1, arg_reg));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_2, 0));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(dynptr)));
    EMIT_KFUNC_CALL(program, kfunc);

    // If the function call failed, quit the program
    {
        _clean_bf_jmpctx_ struct bf_jmpctx _ =
            bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_0, 0, 0));

        // Update the error counter
        EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
        EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
        EMIT_LOAD_COUNTERS_FD_FIXUP(program, BPF_REG_2);
        EMIT(program,
             BPF_MOV32_IMM(BPF_REG_3, bf_codegen_error_counter_idx(program)));
        EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_UPDATE_COUNTERS);

        if (bf_ctx_is_verbose(BF_VERBOSE_BPF))
            EMIT_PRINT(program, "failed to create a new dynamic pointer");

        r = program->runtime.ops->get_verdict(BF_VERDICT_ACCEPT, &ret_code);
        if (r)
            return r;

        EMIT(program, BPF_MOV64_IMM(BPF_REG_0, ret_code));
        EMIT(program, BPF_EXIT_INSN());
    }

    return 0;
}

int bf_stub_make_ctx_xdp_dynptr(struct bf_codegen *program, int md_reg)
{
    assert(program);

    return _bf_stub_make_ctx_dynptr(program, md_reg, "bpf_dynptr_from_xdp");
}

int bf_stub_make_ctx_skb_dynptr(struct bf_codegen *program, int skb_reg)
{
    assert(program);

    return _bf_stub_make_ctx_dynptr(program, skb_reg, "bpf_dynptr_from_skb");
}

int bf_stub_parse_l2_ethhdr(struct bf_codegen *program)
{
    struct bf_jmpctx ipv4;
    struct bf_jmpctx ipv6;
    int r;

    assert(program);

    // Call bpf_dynptr_slice()
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_2, 0));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l2)));
    EMIT(program, BPF_MOV64_IMM(BPF_REG_4, sizeof(struct ethhdr)));

    EMIT(program,
         BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_4, BF_PROG_CTX_OFF(l2_size)));

    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

    // If the packet is too short for the Ethernet header, drop it
    r = _bf_stub_parser_drop_unless(program,
                                    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));
    if (r)
        return r;

    // Store the L2 header address into the runtime context
    EMIT(program,
         BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, BF_PROG_CTX_OFF(l2_hdr)));

    // Store the L3 protocol ID in r7
    EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_7, BPF_REG_0,
                              offsetof(struct ethhdr, h_proto)));

    // Set bf_runtime.l3_offset
    EMIT(program, BPF_ST_MEM(BPF_W, BPF_REG_10, BF_PROG_CTX_OFF(l3_offset),
                             sizeof(struct ethhdr)));

    // Send untagged IP directly to L3 parsing.
    ipv4 = bf_jmpctx_get(program,
                         BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, htobe16(ETH_P_IP), 0));
    ipv6 = bf_jmpctx_get(
        program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_7, htobe16(ETH_P_IPV6), 0));

    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_2, BPF_REG_7));
    EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_PARSE_L2);

    // The parser ELF stub returns -1 on error
    r = _bf_stub_parser_drop_unless(program,
                                    BPF_JMP32_IMM(BPF_JNE, BPF_REG_0, -1, 0));
    if (r)
        return r;

    EMIT(program, BPF_MOV32_REG(BPF_REG_7, BPF_REG_0));
    bf_jmpctx_cleanup(&ipv4);
    bf_jmpctx_cleanup(&ipv6);

    return 0;
}

int bf_stub_parse_l3_hdr(struct bf_codegen *program)
{
    _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_default();
    int r;

    assert(program);

    // Packets without a supported L3 header have no L4 protocol
    EMIT(program, BPF_ST_MEM(BPF_B, BPF_REG_10, BF_PROG_CTX_OFF(l4_proto),
                             IPPROTO_NONE));

    /* Keep the EtherType in r7 for meta.l3_proto. A zero size in r4 skips
     * the header read when the EtherType is neither IPv4 nor IPv6. */
    {
        _clean_bf_swich_ struct bf_swich swich =
            bf_swich_get(program, BPF_REG_7);

        EMIT_SWICH_OPTION(&swich, htobe16(ETH_P_IP),
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct iphdr)));
        EMIT_SWICH_OPTION(&swich, htobe16(ETH_P_IPV6),
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct ipv6hdr)));
        EMIT_SWICH_DEFAULT(
            &swich, BPF_MOV64_IMM(BPF_REG_4, 0),
            BPF_ST_MEM(BPF_DW, BPF_REG_10, BF_PROG_CTX_OFF(l3_hdr), 0));

        r = bf_swich_generate(&swich);
        if (r)
            return r;
    }
    _ = bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_4, 0, 0));

    EMIT(program,
         BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_4, BF_PROG_CTX_OFF(l3_size)));

    // Call bpf_dynptr_slice()
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program,
         BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, BF_PROG_CTX_OFF(l3_offset)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l2)));
    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

    // If the packet is too short for the L3 header, drop it
    r = _bf_stub_parser_drop_unless(program,
                                    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));
    if (r)
        return r;

    // Store the L3 header address into the runtime context
    EMIT(program,
         BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, BF_PROG_CTX_OFF(l3_hdr)));

    /* Unsupported L3 protocols have been filtered out at the beginning of this
     * function and would jump over the block below, so there is no need to
     * worry about them here. */
    {
        // IPv4
        _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_get(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_7, htobe16(ETH_P_IP), 0));

        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_1, BPF_REG_0, 0));
        EMIT(program, BPF_ALU64_IMM(BPF_AND, BPF_REG_1, 0x0f));

        /* With an IHL smaller than the fixed IPv4 header, the L4 header would
         * be read from inside the IPv4 header. */
        r = _bf_stub_parser_drop_unless(
            program,
            BPF_JMP_IMM(BPF_JGE, BPF_REG_1, sizeof(struct iphdr) / 4, 0));
        if (r)
            return r;

        EMIT(program, BPF_ALU64_IMM(BPF_LSH, BPF_REG_1, 2));
        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_offset)));
        EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_1, BPF_REG_2));
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_1,
                                  BF_PROG_CTX_OFF(l4_offset)));
        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_8, BPF_REG_0,
                                  offsetof(struct iphdr, protocol)));
        EMIT(program, BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_8,
                                  BF_PROG_CTX_OFF(l4_proto)));

        /* A fragment other than the first one doesn't start with the L4
         * header: process it as if it had no L4 protocol. */
        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_3, BPF_REG_0,
                                  offsetof(struct iphdr, frag_off)));
        EMIT(program, BPF_JMP_IMM(BPF_JSET, BPF_REG_3,
                                  htobe16(_BF_IPV4_FRAG_OFFSET_MASK), 1));
        EMIT(program, BPF_JMP_A(1));
        EMIT(program, BPF_MOV64_IMM(BPF_REG_8, IPPROTO_NONE));

        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_4, BPF_REG_0,
                                  offsetof(struct iphdr, tot_len)));
        EMIT(program, BPF_ENDIAN(BPF_TO_BE, BPF_REG_4, 16));
        EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_4, BPF_REG_2));
        {
            /* A possible BIG TCP packet has a zero Total Length and more
             * than UINT16_MAX bytes at L3. Check the actual buffer size. */
            _clean_bf_jmpctx_ struct bf_jmpctx nonzero = bf_jmpctx_get(
                program, BPF_JMP_REG(BPF_JNE, BPF_REG_4, BPF_REG_2, 0));
            _clean_bf_jmpctx_ struct bf_jmpctx not_tcp = bf_jmpctx_get(
                program, BPF_JMP_IMM(BPF_JNE, BPF_REG_8, IPPROTO_TCP, 0));
            _clean_bf_jmpctx_ struct bf_jmpctx fragmented =
                bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JSET, BPF_REG_3,
                                                   htobe16(_BF_IPV4_MF), 0));

            EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
            EMIT(program,
                 BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
            EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, UINT16_MAX));
            EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
            EMIT(program,
                 BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l4)));
            EMIT(program, BPF_MOV64_IMM(BPF_REG_4, 1));
            EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

            r = _bf_stub_parser_drop_unless(
                program, BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));
            if (r)
                return r;
            EMIT(program, BPF_MOV32_IMM(BPF_REG_4, -1));
        }

        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_1, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l4_offset)));
        r = _bf_stub_parser_drop_unless(
            program, BPF_JMP_REG(BPF_JGE, BPF_REG_4, BPF_REG_1, 0));
        if (r)
            return r;
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_4,
                                  BF_PROG_CTX_OFF(ip_payload_end)));
    }

    {
        // IPv6
        struct bf_jmpctx tcpjmp, udpjmp, noehjmp, ehjmp;
        struct bpf_insn ld64[2] = {BPF_LD_IMM64(BPF_REG_2, _BF_LOW_EH_BITMASK)};
        _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_get(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_7, htobe16(ETH_P_IPV6), 0));

        EMIT(program, BPF_LDX_MEM(BPF_B, BPF_REG_8, BPF_REG_0,
                                  offsetof(struct ipv6hdr, nexthdr)));

        EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10,
                                  BF_PROG_CTX_OFF(l3_offset)));
        EMIT(program,
             BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, sizeof(struct ipv6hdr)));
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_2,
                                  BF_PROG_CTX_OFF(l4_offset)));
        EMIT(program, BPF_LDX_MEM(BPF_H, BPF_REG_3, BPF_REG_0,
                                  offsetof(struct ipv6hdr, payload_len)));
        EMIT(program, BPF_ENDIAN(BPF_TO_BE, BPF_REG_3, 16));
        EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_2, BPF_REG_3));
        {
            /* For a possible jumbogram, the dynptr bounds header reads: use
             * the packet size as the end of the payload. Don't use a
             * constant: the verifier would then track the offset of every
             * extension header precisely, and reach its complexity limit. */
            _clean_bf_jmpctx_ struct bf_jmpctx nonzero =
                bf_jmpctx_get(program, BPF_JMP_IMM(BPF_JNE, BPF_REG_3, 0, 0));
            _clean_bf_jmpctx_ struct bf_jmpctx nohop = bf_jmpctx_get(
                program, BPF_JMP_IMM(BPF_JNE, BPF_REG_8, IPPROTO_HOPOPTS, 0));
            EMIT(program, BPF_LDX_MEM(BPF_DW, BPF_REG_2, BPF_REG_10,
                                      BF_PROG_CTX_OFF(pkt_size)));
        }
        EMIT(program, BPF_STX_MEM(BPF_W, BPF_REG_10, BPF_REG_2,
                                  BF_PROG_CTX_OFF(ip_payload_end)));

        /* Fast path for TCP and UDP: quickly recognize the most used protocol
         * to process them as fast as possible. */
        tcpjmp = bf_jmpctx_get(program,
                               BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_TCP, 0));
        udpjmp = bf_jmpctx_get(program,
                               BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_UDP, 0));

        /* For all the EH protocol numbers <64, use a bitmask:
         *
         * Pseudo-code:
         * - r3 = 1 << r8 (nexthdr)
         * - r3 = r3 & mask
         * - if r3 != 0: go to slow path (EH present) */
        EMIT(program, ld64[0]);
        EMIT(program, ld64[1]);
        EMIT(program, BPF_JMP_IMM(BPF_JGE, BPF_REG_8, 64, 4));
        EMIT(program, BPF_MOV64_IMM(BPF_REG_3, 1));
        EMIT(program, BPF_ALU64_REG(BPF_LSH, BPF_REG_3, BPF_REG_8));
        EMIT(program, BPF_ALU64_REG(BPF_AND, BPF_REG_3, BPF_REG_2));
        EMIT(program, BPF_JMP_IMM(BPF_JNE, BPF_REG_3, 0, 4));

        // EH with protocol numbers >64 are processed individually
        EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, 135, 3));
        EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, 139, 2));
        EMIT(program, BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, 140, 1));

        // If no EH matched, nexthdr is L4, skip EH processing
        noehjmp = bf_jmpctx_get(program, BPF_JMP_A(0));

        // Process EH
        EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
        EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(arg)));
        EMIT_FIXUP_ELFSTUB(program, BF_ELFSTUB_PARSE_IPV6);

        // The parser ELF stub returns -1 on error
        r = _bf_stub_parser_drop_unless(
            program, BPF_JMP32_IMM(BPF_JNE, BPF_REG_0, -1, 0));
        if (r)
            return r;

        EMIT(program, BPF_MOV32_REG(BPF_REG_8, BPF_REG_0));

        ehjmp = bf_jmpctx_get(program, BPF_JMP_A(0));

        // If no EH found, all the jmp will end up here
        bf_jmpctx_cleanup(&tcpjmp);
        bf_jmpctx_cleanup(&udpjmp);
        bf_jmpctx_cleanup(&noehjmp);

        // Process IPv6 header, no EH (BPF_REG_8 already contains nexthdr)
        EMIT(program, BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_8,
                                  BF_PROG_CTX_OFF(l4_proto)));

        bf_jmpctx_cleanup(&ehjmp);
    }

    return 0;
}

int bf_stub_parse_l4_hdr(struct bf_codegen *program)
{
    _clean_bf_jmpctx_ struct bf_jmpctx _ = bf_jmpctx_default();
    int r;

    assert(program);

    /* Parse the L4 protocol and handle unuspported protocol, similarly to
     * bf_stub_parse_l3_hdr() above. */
    {
        _clean_bf_swich_ struct bf_swich swich =
            bf_swich_get(program, BPF_REG_8);

        EMIT_SWICH_OPTION(&swich, IPPROTO_TCP,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct tcphdr)));
        EMIT_SWICH_OPTION(&swich, IPPROTO_UDP,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct udphdr)));
        EMIT_SWICH_OPTION(&swich, IPPROTO_ICMP,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct icmphdr)));
        EMIT_SWICH_OPTION(&swich, IPPROTO_ICMPV6,
                          BPF_MOV64_IMM(BPF_REG_4, sizeof(struct icmp6hdr)));
        EMIT_SWICH_DEFAULT(&swich, BPF_MOV64_IMM(BPF_REG_8, IPPROTO_NONE));

        r = bf_swich_generate(&swich);
        if (r)
            return r;
    }
    _ = bf_jmpctx_get(program,
                      BPF_JMP_IMM(BPF_JEQ, BPF_REG_8, IPPROTO_NONE, 0));

    EMIT(program,
         BPF_LDX_MEM(BPF_W, BPF_REG_2, BPF_REG_10, BF_PROG_CTX_OFF(l4_offset)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_2));
    EMIT(program, BPF_ALU64_REG(BPF_ADD, BPF_REG_1, BPF_REG_4));
    EMIT(program, BPF_LDX_MEM(BPF_W, BPF_REG_3, BPF_REG_10,
                              BF_PROG_CTX_OFF(ip_payload_end)));
    r = _bf_stub_parser_drop_unless(
        program, BPF_JMP_REG(BPF_JLE, BPF_REG_1, BPF_REG_3, 0));
    if (r)
        return r;

    EMIT(program,
         BPF_STX_MEM(BPF_B, BPF_REG_10, BPF_REG_4, BF_PROG_CTX_OFF(l4_size)));

    // Call bpf_dynptr_slice()
    EMIT(program, BPF_MOV64_REG(BPF_REG_1, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_1, BF_PROG_CTX_OFF(dynptr)));
    EMIT(program, BPF_MOV64_REG(BPF_REG_3, BPF_REG_10));
    EMIT(program, BPF_ALU64_IMM(BPF_ADD, BPF_REG_3, BF_PROG_CTX_OFF(l4)));
    EMIT_KFUNC_CALL(program, "bpf_dynptr_slice");

    /* If the packet is too short for the L4 header, drop it. Linux drops such
     * a packet, unless it's an IPv4 first fragment: Linux accepts it and
     * reassembles the packet. bpfilter can't filter such a packet properly
     * yet: the first fragment can contain the ports while the next one
     * contains the TCP flags, and the rules on the L4 header don't apply to
     * the fragments other than the first one. */
    r = _bf_stub_parser_drop_unless(program,
                                    BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 0));
    if (r)
        return r;

    // Store the L4 header address into the runtime context
    EMIT(program,
         BPF_STX_MEM(BPF_DW, BPF_REG_10, BPF_REG_0, BF_PROG_CTX_OFF(l4_hdr)));

    return 0;
}

int bf_stub_rule_check_protocol(struct bf_codegen *program,
                                const struct bf_matcher_meta *meta)
{
    assert(program);
    assert(meta);

    switch (meta->layer) {
    case BF_MATCHER_LAYER_3:
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_7,
                                 htobe16((uint16_t)meta->hdr_id), 0));
        break;
    case BF_MATCHER_LAYER_4:
        EMIT_FIXUP_JMP_NEXT_RULE(
            program, BPF_JMP_IMM(BPF_JNE, BPF_REG_8, (uint8_t)meta->hdr_id, 0));
        break;
    default:
        return bf_err_r(-EINVAL, "rule can't check for layer ID %d",
                        meta->layer);
    }

    return 0;
}

int bf_stub_load_header(struct bf_codegen *program,
                        const struct bf_matcher_meta *meta, int reg)
{
    assert(program);
    assert(meta);

    switch (meta->layer) {
    case BF_MATCHER_LAYER_3:
        EMIT(program,
             BPF_LDX_MEM(BPF_DW, reg, BPF_REG_10, BF_PROG_CTX_OFF(l3_hdr)));
        EMIT_FIXUP_JMP_NEXT_RULE(program, BPF_JMP_IMM(BPF_JEQ, reg, 0, 0));
        break;
    case BF_MATCHER_LAYER_4:
        EMIT(program,
             BPF_LDX_MEM(BPF_DW, reg, BPF_REG_10, BF_PROG_CTX_OFF(l4_hdr)));
        break;
    default:
        return bf_err_r(-EINVAL,
                        "layer ID %d is not a valid layer to load header for",
                        meta->layer);
    }

    return 0;
}

int bf_stub_load(struct bf_codegen *program, size_t src_offset, size_t size,
                 int dst_offset)
{
    size_t src_off = src_offset;
    int dst_off = dst_offset;
    size_t remaining_size = size;

    assert(program);

    while (remaining_size) {
        int bpf_size = BPF_B;
        size_t copy_bytes = 1;

        if (BF_ALIGNED_64(src_off) && BF_ALIGNED_64(dst_off) &&
            remaining_size >= 8) {
            bpf_size = BPF_DW;
            copy_bytes = 8;
        } else if (BF_ALIGNED_32(src_off) && BF_ALIGNED_32(dst_off) &&
                   remaining_size >= 4) {
            bpf_size = BPF_W;
            copy_bytes = 4;
        } else if (BF_ALIGNED_16(src_off) && BF_ALIGNED_16(dst_off) &&
                   remaining_size >= 2) {
            bpf_size = BPF_H;
            copy_bytes = 2;
        }

        EMIT(program, BPF_LDX_MEM(bpf_size, BPF_REG_1, BPF_REG_6, src_off));
        EMIT(program, BPF_STX_MEM(bpf_size, BPF_REG_10, BPF_REG_1, dst_off));

        remaining_size -= copy_bytes;
        src_off += copy_bytes;
        dst_off += (int)copy_bytes;
    }

    return 0;
}

int bf_stub_store(struct bf_codegen *program, int reg, size_t size,
                  int dst_offset)
{
    int dst_off = dst_offset;
    size_t remaining_size = size;

    assert(program);

    if (size > 8)
        return bf_err_r(-E2BIG, "bf_stub_store copies at most 8 bytes");

    while (remaining_size) {
        int bpf_size = BPF_B;
        size_t copy_bytes = 1;

        if (BF_ALIGNED_64(dst_off) && remaining_size >= 8) {
            bpf_size = BPF_DW;
            copy_bytes = 8;
        } else if (BF_ALIGNED_32(dst_off) && remaining_size >= 4) {
            bpf_size = BPF_W;
            copy_bytes = 4;
        } else if (BF_ALIGNED_16(dst_off) && remaining_size >= 2) {
            bpf_size = BPF_H;
            copy_bytes = 2;
        }

        EMIT(program, BPF_STX_MEM(bpf_size, BPF_REG_10, reg, dst_off));

        remaining_size -= copy_bytes;
        dst_off += (int)copy_bytes;

        if (remaining_size)
            EMIT(program, BPF_ALU64_IMM(BPF_RSH, reg, copy_bytes * 8));
    }

    return 0;
}

int bf_stub_stx_payload(struct bf_codegen *program,
                        const struct bf_matcher_meta *meta, size_t offset)
{
    assert(program);
    assert(meta);

    return bf_stub_load(program, meta->hdr_payload_offset,
                        meta->hdr_payload_size, BF_PROG_SCR_OFF(offset));
}
