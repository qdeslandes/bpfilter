/* SPDX-License-Identifier: GPL-2.0-only */

#include "Chain.hpp"
#include "Matcher.hpp"
#include "Rule.hpp"
#include "test.hpp"

extern "C" {
#include <bpfilter/bpfilter.h>
}

namespace
{

/* The parser bounds extension and transport headers by both the packet and
 * the IPv6 Payload Length. For a possible jumbogram, the packet bounds reads.
 * Parser drops must occur before rule evaluation. */

constexpr uint16_t dport = 80;

// The headers fit in the IPv6 payload
bft::Packet pkt_valid(size_t padding = 0)
{
    auto pkt = bft::Ethernet {} / bft::IPv6 {} / bft::IPv6HopByHop {} /
               bft::TCP {.dport = dport};
    pkt.len += padding;
    return pkt;
}

// The payload ends inside the Hop-by-Hop header
bft::Packet pkt_end_in_hop()
{
    return bft::Ethernet {} / bft::IPv6 {.payload_len = 4} /
           bft::IPv6HopByHop {} / bft::TCP {.dport = dport};
}

// The payload ends right after the Hop-by-Hop header, before the TCP header
bft::Packet pkt_end_after_hop()
{
    return bft::Ethernet {} / bft::IPv6 {.payload_len = 8} /
           bft::IPv6HopByHop {} / bft::TCP {.dport = dport};
}

// The packet ends before the length field of the Hop-by-Hop header
bft::Packet pkt_truncated()
{
    auto pkt = pkt_valid();
    pkt.len = bft::Ethernet::size() + bft::IPv6::size() + 1;
    return pkt;
}

// An initial Hop-by-Hop header with zero Payload Length uses packet bounds.
bft::Packet pkt_zero_len()
{
    return bft::Ethernet {} / bft::IPv6 {.payload_len = 0} /
           bft::IPv6HopByHop {} / bft::TCP {.dport = dport};
}

// Repeated Hop-by-Hop headers within the extension header count limit
bft::Packet pkt_duplicate_hop()
{
    auto pkt = bft::Ethernet {} / bft::IPv6 {};
    for (int i = 0; i < 12; ++i)
        pkt = pkt / bft::IPv6HopByHop {};
    return pkt / bft::TCP {.dport = dport};
}

// Exercise the count limit with Hop-by-Hop only in the first position.
bft::Packet pkt_eh_chain(int count)
{
    auto pkt = bft::Ethernet {} / bft::IPv6 {} / bft::IPv6HopByHop {};
    for (int i = 1; i < count; ++i)
        pkt = pkt / bft::IPv6DstOpts {};
    return pkt / bft::TCP {.dport = dport};
}

void ipv6_tcp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_tcp_dport", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {
                            bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_valid(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_valid(8), BF_VERDICT_ACCEPT, {{0, 1}}},
            {bft::Ethernet {} / bft::IPv6 {.payload_len = 0},
             BF_VERDICT_DROP,
             {{bft::Policy, 1}}},
            {bft::Ethernet {} / bft::IPv6 {.payload_len = 19} /
                 bft::TCP {.dport = dport},
             BF_VERDICT_DROP,
             {{bft::ParserDrop, 1}}},
            {pkt_end_in_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_end_after_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_truncated(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_zero_len(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {bft::Ethernet {} / bft::IPv6 {.payload_len = 0} /
                 bft::IPv6HopByHop {} / bft::IPv6Fragment {} /
                 bft::TCP {.dport = dport},
             BF_VERDICT_DROP,
             {{bft::ParserDrop, 1}}},
            {bft::Ethernet {} / bft::IPv6 {} / bft::IPv6DstOpts {} /
                 bft::IPv6HopByHop {},
             BF_VERDICT_DROP,
             {{bft::ParserDrop, 1}}},
            {pkt_duplicate_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_eh_chain(12), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_eh_chain(13), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

void ipv6_nexthdr_tcp(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_nexthdr_tcp", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {
                            bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                        {bft::TCP::ip_proto}),
                        },
                        bf_counter()),
        {
            {pkt_valid(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_end_in_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_end_after_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_truncated(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_zero_len(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_eh_chain(12), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_eh_chain(13), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

void ipv6_nexthdr_hop(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_nexthdr_hop", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {
                            bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                        {bft::IPv6HopByHop::ip_proto}),
                        },
                        bf_counter()),
        {
            {pkt_valid(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_end_in_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_end_after_hop(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_truncated(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_zero_len(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_eh_chain(12), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_eh_chain(13), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

/* BPF_PROG_TEST_RUN requires a full IPv6 header for TC, so use XDP. */
void ipv6_truncated(void ** /* state */)
{
    auto pkt = pkt_valid();
    pkt.len = bft::Ethernet::size() + bft::IPv6::size() - 1;

    bft::assert_prog_run(
        {BF_HOOK_XDP},
        bf::Chain("ipv6_truncated", BF_HOOK_XDP, BF_VERDICT_ACCEPT),
        {
            {pkt, BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv6_tcp_dport),
        cmocka_unit_test(ipv6_nexthdr_tcp),
        cmocka_unit_test(ipv6_nexthdr_hop),
        cmocka_unit_test(ipv6_truncated),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
