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

/* Verify that the rules on the L4 header apply to the first fragment of an IPv6
 * packet, and that the parser drops a first fragment too short for the L4
 * header. Linux drops such a first fragment when it reassembles the packet (RFC
 * 8200, section 4.5), but a host can forward it without reassembling it.
 *
 * The other fragments don't start with the L4 header: the rules on the L4
 * header don't apply to them, so the policy decides. ip6.nexthdr and
 * meta.l4_proto still match them, using the Next Header of their Fragment
 * header.
 *
 * Each chain drops the packets that its rule matches: rule 0 counts them. The
 * policy accepts the other packets, and the parser drops the truncated first
 * fragment.
 *
 * Linux reassembles a first fragment from the bytes within its Payload Length:
 * the parser drops a first fragment whose extension or L4 header ends after
 * the Payload Length, even if the packet contains the entire header. */

constexpr uint16_t dport = 22;

// First fragment with the whole TCP header
bft::Packet pkt_first_frag()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Fragment {.more = true} /
           bft::TCP {.dport = dport};
}

// First fragment with the first 8 bytes of the TCP header
bft::Packet pkt_tiny_first_frag()
{
    auto pkt = bft::Ethernet {} / bft::IPv6 {.payload_len = 16} /
               bft::IPv6Fragment {.more = true} / bft::TCP {.dport = dport};
    pkt.len = bft::Ethernet::size() + bft::IPv6::size() +
              bft::IPv6Fragment::size() + 8;
    return pkt;
}

/* First fragment with two extension headers and the whole TCP header, but a
 * Payload Length that ends after the first extension header */
bft::Packet pkt_short_first_frag()
{
    return bft::Ethernet {} / bft::IPv6 {.payload_len = 16} /
           bft::IPv6Fragment {.more = true} / bft::IPv6DstOpts {} /
           bft::IPv6DstOpts {} / bft::TCP {.dport = dport};
}

/* First fragment with an extension header and the whole TCP header, but a
 * Payload Length that ends after the extension header */
bft::Packet pkt_no_l4_first_frag()
{
    return bft::Ethernet {} / bft::IPv6 {.payload_len = 16} /
           bft::IPv6Fragment {.more = true} / bft::IPv6DstOpts {} /
           bft::TCP {.dport = dport};
}

// Second fragment, at offset 8, whose data looks like a TCP header
bft::Packet pkt_next_frag()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Fragment {.offset = 1} /
           bft::TCP {.dport = dport};
}

void ipv6_frag_tcp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_frag_tcp_dport", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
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
            {pkt_no_l4_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_next_frag(), BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
        });
}

void ipv6_frag_nexthdr_tcp(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_frag_nexthdr_tcp", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
            << bf::Rule(BF_VERDICT_DROP,
                        {
                            bf::Matcher(BF_MATCHER_IP6_NEXTHDR, BF_MATCHER_EQ,
                                        {bft::TCP::ip_proto}),
                        },
                        bf_counter()),
        {
            {pkt_first_frag(), BF_VERDICT_DROP, {{0, 1}}},
            {pkt_tiny_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_short_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_no_l4_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_next_frag(), BF_VERDICT_DROP, {{0, 1}}},
        });
}

void ipv6_frag_l4_proto(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv6_frag_l4_proto", BF_HOOK_XDP, BF_VERDICT_ACCEPT)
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
            {pkt_no_l4_first_frag(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_next_frag(), BF_VERDICT_DROP, {{0, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv6_frag_tcp_dport),
        cmocka_unit_test(ipv6_frag_nexthdr_tcp),
        cmocka_unit_test(ipv6_frag_l4_proto),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
