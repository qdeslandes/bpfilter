/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/ipv6.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <stddef.h>

#include "cgen/runtime.h"

/* Linux drops packets with more than 12 extension headers since v7.1
 * (IP6_MAX_EXT_HDRS_CNT), older kernels have no limit. Past this limit, the
 * parser can't find the L4 header, so rules on L4 fields would not apply: drop
 * these packets. */
#define BF_IPV6_EXT_MAX_CHAIN 12

// Fragment Offset field of the Fragment header, before the M flag
#define BF_IPV6_FRAG_OFFSET_MASK 0xfff8

int bf_parse_ipv6(struct bf_runtime *ctx)
{
    struct ipv6hdr *ip6hdr = ctx->l3_hdr;
    __u8 next_hdr_type = ip6hdr->nexthdr;
    __u8 eh = 0;

    ctx->l4_offset = ctx->l3_offset + sizeof(struct ipv6hdr);

    for (int i = 0;; ++i) {
        struct ipv6_opt_hdr _ext;
        struct ipv6_opt_hdr *ext;
        __be16 _off;
        __be16 *off;

        switch (next_hdr_type) {
        case IPPROTO_HOPOPTS:
            eh |= BF_IPV6_EH_HOPOPTS_MASK;
            break;
        case IPPROTO_ROUTING:
            eh |= BF_IPV6_EH_ROUTING_MASK;
            break;
        case IPPROTO_DSTOPTS:
            eh |= BF_IPV6_EH_DSTOPTS_MASK;
            break;
        case IPPROTO_FRAGMENT:
            eh |= BF_IPV6_EH_FRAGMENT_MASK;
            break;
        case IPPROTO_AH:
            eh |= BF_IPV6_EH_AH_MASK;
            break;
        case IPPROTO_MH:
            eh |= BF_IPV6_EH_MH_MASK;
            break;
        default:
            ctx->ipv6_eh = eh;
            ctx->l4_proto = next_hdr_type;
            return next_hdr_type;
        }

        // The chain is longer than the limit
        if (i == BF_IPV6_EXT_MAX_CHAIN)
            return -1;

        ext =
            bpf_dynptr_slice(&ctx->dynptr, ctx->l4_offset, &_ext, sizeof(_ext));
        if (!ext)
            return -1;

        // Hop-by-Hop can only be announced by the IPv6 header.
        if (ext->nexthdr == IPPROTO_HOPOPTS)
            return -1;

        /* The Mobility Header is the last header: its Payload Proto must be
         * IPPROTO_NONE (RFC 6275, section 6.1.1), Linux drops the packet
         * otherwise. */
        if (next_hdr_type == IPPROTO_MH) {
            if (ext->nexthdr != IPPROTO_NONE)
                return -1;
            ctx->ipv6_eh = eh;
            ctx->l4_proto = IPPROTO_NONE;
            return IPPROTO_NONE;
        }

        if (next_hdr_type == IPPROTO_AH) {
            ctx->l4_offset += (ext->hdrlen + 2) * 4;
        } else if (next_hdr_type == IPPROTO_FRAGMENT) {
            /* A fragment other than the first one doesn't start with the L4
             * header: process it as if it had no L4 protocol. */
            off = bpf_dynptr_slice(&ctx->dynptr, ctx->l4_offset + 2, &_off,
                                   sizeof(_off));
            if (!off)
                return -1;
            if (*off & bpf_htons(BF_IPV6_FRAG_OFFSET_MASK)) {
                ctx->ipv6_eh = eh;
                ctx->l4_proto = ext->nexthdr;
                return IPPROTO_NONE;
            }

            // Fixed size: the second byte is reserved, not a length
            ctx->l4_offset += 8;
        } else {
            ctx->l4_offset += (ext->hdrlen + 1) * 8;
        }

        next_hdr_type = ext->nexthdr;
    }
}
