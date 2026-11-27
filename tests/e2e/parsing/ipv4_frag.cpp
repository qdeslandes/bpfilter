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

/* Verify that the rules on the L4 header apply to the first fragment of an IPv4
 * packet, and that the parser drops a first fragment too short for the L4
 * header: Linux reassembles such a fragment, so the rules on the L4 header
 * would not apply to the reassembled packet (RFC 1858).
 *
 * The other fragments don't start with the L4 header: the rules on the L4
 * header don't apply to them, so the policy decides. meta.l4_proto still
 * matches them, using the Protocol of their IPv4 header.
 *
 * Each chain drops the packets that its rule matches: rule 0 counts them. The
 * policy accepts the other packets, and the parser drops the truncated first
 * fragment.
 *
 * Linux reassembles a first fragment from the bytes within its Total Length:
 * the parser drops a first fragment whose Total Length ends inside the TCP
 * header, even if the packet contains the whole TCP header. A UDP first
 * fragment with 8 bytes has its whole L4 header: the rules apply to it. */

constexpr uint16_t dport = 22;

// First fragment with the whole TCP header
bft::Packet pkt_first_frag()
{
    return bft::Ethernet {} / bft::IPv4 {.more = true} /
           bft::TCP {.dport = dport};
}

// First fragment with the first 8 bytes of the TCP header
bft::Packet pkt_tiny_first_frag()
{
    auto pkt = bft::Ethernet {} / bft::IPv4 {.tot_len = 28, .more = true} /
               bft::TCP {.dport = dport};
    pkt.len = bft::Ethernet::size() + bft::IPv4::size() + 8;
    return pkt;
}

// The packet contains a full TCP header, but the Total Length does not.
bft::Packet pkt_short_first_frag(uint16_t total_len = 28)
{
    return bft::Ethernet {} / bft::IPv4 {.tot_len = total_len, .more = true} /
           bft::TCP {.dport = dport};
}

// UDP first fragment with the UDP header only
bft::Packet pkt_udp_first_frag()
{
    return bft::Ethernet {} / bft::IPv4 {.more = true} /
           bft::UDP {.dport = dport};
}

// Second fragment, at offset 8, whose data looks like a TCP header
bft::Packet pkt_next_frag()
{
    return bft::Ethernet {} / bft::IPv4 {.frag_offset = 1} /
           bft::TCP {.dport = dport};
}

void ipv4_frag_tcp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv4_frag_tcp_dport", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_first_frag(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_tiny_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_short_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_short_first_frag(36), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_next_frag(), BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
        });
}

void ipv4_frag_udp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv4_frag_udp_dport", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_UDP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_udp_first_frag(), BF_VERDICT_DROP, {{0, 1}}},
        });
}

void ipv4_frag_l4_proto(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv4_frag_l4_proto", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_META_L4_PROTO, BF_MATCHER_EQ,
                                        bft_u16_payload(bft::TCP::ip_proto)),
                        },
                        bf_counter()),
        {
            {pkt_first_frag(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_tiny_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_short_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_next_frag(), BF_VERDICT_DROP, {{0, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv4_frag_tcp_dport),
        cmocka_unit_test(ipv4_frag_udp_dport),
        cmocka_unit_test(ipv4_frag_l4_proto),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
