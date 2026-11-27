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
    __u8 next_hdr_type = ((struct ipv6hdr *)ctx->l3_hdr)->nexthdr;
    __u32 offset = ctx->l4_offset;
    __u32 payload_end = ctx->ipv6_payload_end;
    __u8 eh = 0;

    for (int i = 0;; ++i) {
        struct ipv6_opt_hdr _ext;
        struct ipv6_opt_hdr *ext;
        __u8 last_byte;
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
            ctx->l4_offset = offset;
            ctx->ipv6_eh = eh;
            ctx->l4_proto = next_hdr_type;
            return next_hdr_type;
        }

        // The chain is longer than the limit
        if (i == BF_IPV6_EXT_MAX_CHAIN)
            return -1;

        if (offset + sizeof(_ext) > payload_end)
            return -1;
        ext = bpf_dynptr_slice(&ctx->dynptr, offset, &_ext, sizeof(_ext));
        if (!ext)
            return -1;

        // Hop-by-Hop can only be announced by the IPv6 header.
        __u8 following = ext->nexthdr;
        if (following == IPPROTO_HOPOPTS)
            return -1;

        __u32 len = (ext->hdrlen + 1) * 8;
        if (next_hdr_type == IPPROTO_AH)
            len = (ext->hdrlen + 2) * 4;
        else if (next_hdr_type == IPPROTO_FRAGMENT)
            len = 8; // The second byte is reserved for a Fragment Header.

        // The last byte must exist even if this header ends the walk.
        if (offset + len > payload_end ||
            !bpf_dynptr_slice(&ctx->dynptr, offset + len - 1, &last_byte,
                              sizeof(last_byte)))
            return -1;

        /* The Mobility Header is the last header: its Payload Proto must be
         * IPPROTO_NONE (RFC 6275, section 6.1.1), Linux drops the packet
         * otherwise. */
        if (next_hdr_type == IPPROTO_MH) {
            if (following != IPPROTO_NONE)
                return -1;
            ctx->ipv6_eh = eh;
            ctx->l4_proto = IPPROTO_NONE;
            return IPPROTO_NONE;
        }

        if (next_hdr_type == IPPROTO_FRAGMENT) {
            /* Jumbograms cannot contain a Fragment Header. With a Payload
             * Length of 0, only a possible jumbogram reaches this point. */
            if (((struct ipv6hdr *)ctx->l3_hdr)->payload_len == 0)
                return -1;

            /* A fragment other than the first one doesn't start with the L4
             * header: process it as if it had no L4 protocol. */
            off =
                bpf_dynptr_slice(&ctx->dynptr, offset + 2, &_off, sizeof(_off));
            if (!off)
                return -1;
            if (*off & bpf_htons(BF_IPV6_FRAG_OFFSET_MASK)) {
                ctx->ipv6_eh = eh;
                ctx->l4_proto = following;
                return IPPROTO_NONE;
            }
        }

        offset += len;
        next_hdr_type = following;
    }
}
