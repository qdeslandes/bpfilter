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

/* Verify that the parser reads the Destination Options header: ip6.nexthdr
 * matches it, and the rules on the L4 header apply to the L4 header that
 * follows it. A packet can contain two Destination Options headers, one before
 * the Fragment header and one after it (RFC 8200, section 4.1).
 *
 * Each chain drops the packets that its rule matches: rule 0 counts them. The
 * policy accepts the other packets, and the parser drops the packet whose
 * Destination Options header ends after the packet. */

constexpr uint16_t dport = 22;

// No Destination Options header
bft::Packet pkt_tcp()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::TCP {.dport = dport};
}

// Destination Options header of 8 bytes
bft::Packet pkt_dstopts()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::IPv6DstOpts {} /
           bft::TCP {.dport = dport};
}

// Destination Options header of 24 bytes
bft::Packet pkt_long_dstopts()
{
    return bft::Ethernet {} / bft::IPv6 {} /
           bft::IPv6DstOpts {.hdr_ext_len = 2} / bft::TCP {.dport = dport};
}

// Destination Options headers before and after the Fragment header
bft::Packet pkt_two_dstopts()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::IPv6DstOpts {} /
           bft::IPv6Fragment {} / bft::IPv6DstOpts {} /
           bft::TCP {.dport = dport};
}

// Destination Options header of 24 bytes, in a packet that ends after 8 of them
bft::Packet pkt_truncated_dstopts()
{
    auto pkt = bft::Ethernet {} / bft::IPv6 {} /
               bft::IPv6DstOpts {.hdr_ext_len = 2} / bft::TCP {.dport = dport};
    pkt.len = bft::Ethernet::size() + bft::IPv6::size() + 8;
    return pkt;
}

void ipv6_dstopts_tcp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_dstopts_tcp_dport", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_tcp(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_dstopts(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_long_dstopts(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_two_dstopts(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_truncated_dstopts(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

void ipv6_dstopts_nexthdr(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_dstopts_nexthdr", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                        {bft::IPv6DstOpts::ip_proto}),
                            bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_tcp(), BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
            {pkt_dstopts(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_long_dstopts(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_two_dstopts(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_truncated_dstopts(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv6_dstopts_tcp_dport),
        cmocka_unit_test(ipv6_dstopts_nexthdr),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
