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

/* Verify that the parser processes the Mobility Header as the last header of
 * the packet, and drops the packets whose Mobility Header announces another
 * header: RFC 6275 (section 6.1.1) requires its Payload Proto to be No Next
 * Header (59), and Linux drops these packets.
 *
 * Each chain drops the packets that its rule matches: rule 0 counts them. The
 * policy accepts the other packets, and the parser drops the packets whose
 * Mobility Header isn't the last header. */

constexpr uint16_t dport = 22;

// The Mobility Header is the last header
bft::Packet pkt_mh(size_t truncation = 0)
{
    auto pkt = bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Mobility {};
    pkt.len -= truncation;
    return pkt;
}

// The Mobility Header announces a TCP header
bft::Packet pkt_mh_tcp()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Mobility {} /
           bft::TCP {.dport = dport};
}

void ipv6_mh_tcp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_mh_tcp_dport", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_mh(), BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
            {pkt_mh(1), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_mh_tcp(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

void ipv6_mh_l4_proto(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_mh_l4_proto", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                        bft_u16_payload(IPPROTO_NONE)),
                        },
                        bf_counter()),
        {
            {pkt_mh(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_mh_tcp(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

void ipv6_mh_nexthdr(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_mh_nexthdr", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                        {bft::IPv6Mobility::ip_proto}),
                        },
                        bf_counter()),
        {
            {pkt_mh(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_mh_tcp(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv6_mh_tcp_dport),
        cmocka_unit_test(ipv6_mh_l4_proto),
        cmocka_unit_test(ipv6_mh_nexthdr),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
