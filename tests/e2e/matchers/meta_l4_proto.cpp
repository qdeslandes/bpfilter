/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2023 Meta Platforms, Inc. and affiliates.
 */

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

extern "C" {
#include <bpfilter/bpfilter.h>
}

/**
 * Verify meta.l4_proto eq matches packets whose L4 protocol equals the
 * configured value and rejects packets with a different protocol.
 */
static void meta_l4_proto_eq(void **state)
{
    auto *test = static_cast<MatcherTest *>(*state);

    BFT_CHAIN_SET(
        bf::Chain("test_meta_l4_proto", test->hook(), BF_VERDICT_ACCEPT)
        << bf::Rule(BF_VERDICT_DROP,
                    {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                 bft_u16_payload(6))},
                    bf_counter()));

    // TCP packet -> l4_proto=6 -> DROP
    bft_assert_prog_run(
        "test_meta_l4_proto", test->hook(),
        bft::Ethernet() /
            bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
            bft::TCP {.sport = 12345, .dport = 80},
        test->verdictDrop());

    // UDP packet -> l4_proto=17 -> ACCEPT
    bft_assert_prog_run(
        "test_meta_l4_proto", test->hook(),
        bft::Ethernet() /
            bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
            bft::UDP {.sport = 12345, .dport = 53},
        test->verdictAccept());

    bft_assert_counter_eq("test_meta_l4_proto", 0, 1, -1);

    // Non-first fragment -> no L4 header, not Hop-by-Hop (0) -> ACCEPT
    auto next_frag =
        bft::Ethernet() / bft::IPv4 {.frag_offset = 1} / bft::TCP {};
    bft::assert_prog_run(
        bf::Chain("test_meta_l4_proto", test->hook(), BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                     bft_u16_payload(0))},
                        bf_counter()),
        {
            {next_frag, BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
        });

    BFT_CHAIN_SET(
        bf::Chain("test_meta_l4_proto", test->hook(), BF_VERDICT_ACCEPT)
        << bf::Rule(BF_VERDICT_DROP,
                    {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                 bft_u16_payload(bft::IPv4::ip_proto))},
                    bf_counter()));

    // IPv4 over IPv4 -> l4_proto=4, whose header isn't parsed -> DROP
    bft_assert_prog_run("test_meta_l4_proto", test->hook(),
                        bft::Ethernet() / bft::IPv4 {} / bft::IPv4 {} /
                            bft::TCP {},
                        test->verdictDrop());

    // IPv4 over IPv6 after a Hop-by-Hop header -> l4_proto=4 -> DROP
    bft_assert_prog_run("test_meta_l4_proto", test->hook(),
                        bft::Ethernet() / bft::IPv6 {} / bft::IPv6HopByHop {} /
                            bft::IPv4 {} / bft::TCP {},
                        test->verdictDrop());

    bft_assert_counter_eq("test_meta_l4_proto", 0, 2, -1);

    // Negation
    BFT_CHAIN_SET(
        bf::Chain("test_meta_l4_proto", test->hook(), BF_VERDICT_ACCEPT)
        << bf::Rule(BF_VERDICT_DROP,
                    {bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                 bft_u16_payload(6), true)},
                    bf_counter()));

    // TCP -> l4_proto=6 -> not eq does not match -> ACCEPT
    bft_assert_prog_run(
        "test_meta_l4_proto", test->hook(),
        bft::Ethernet() /
            bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
            bft::TCP {.sport = 12345, .dport = 80},
        test->verdictAccept());

    // UDP -> l4_proto=17 -> not eq matches -> DROP
    bft_assert_prog_run(
        "test_meta_l4_proto", test->hook(),
        bft::Ethernet() /
            bft::IPv4 {.saddr = "192.0.2.1", .daddr = "192.0.2.2"} /
            bft::UDP {.sport = 12345, .dport = 53},
        test->verdictDrop());

    bft_assert_counter_eq("test_meta_l4_proto", 0, 1, -1);
}

int main()
{
    auto suite = MatcherTestsSuite(BF_MATCHER_META_L4_PROTO);

    suite << MatcherTest(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                         meta_l4_proto_eq);

    return suite.run();
}
