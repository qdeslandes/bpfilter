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

/* Verify that the parser ignores the Total Length: rules match the headers
 * written in the packet. The kernel drops the packets whose Total Length is too
 * short for the headers, after XDP and TC ingress, and before the other hooks.
 * The parser drops a packet too short for the fixed IPv4 header, or whose IHL
 * is smaller than this header.
 *
 * Each chain accepts the packets that its rule matches: rule 0 counts them.
 * The parser drops the other packets: the parser drop counter counts them. */

constexpr uint16_t dport = 80;

// The headers fit in the Total Length
bft::Packet pkt_valid()
{
    return bft::Ethernet {} / bft::IPv4 {} / bft::TCP {.dport = dport};
}

// The Total Length ends inside the IPv4 header
bft::Packet pkt_end_in_ip()
{
    return bft::Ethernet {} / bft::IPv4 {.tot_len = 16} /
           bft::TCP {.dport = dport};
}

// The Total Length ends right after the IPv4 header, before the TCP header
bft::Packet pkt_end_after_ip()
{
    return bft::Ethernet {} / bft::IPv4 {.tot_len = 20} /
           bft::TCP {.dport = dport};
}

// The IHL is smaller than the 5 words of the IPv4 header
bft::Packet pkt_short_ihl()
{
    return bft::Ethernet {} / bft::IPv4 {.ihl = 4} / bft::TCP {.dport = dport};
}

// The packet ends inside the IPv4 header
bft::Packet pkt_truncated()
{
    auto pkt = pkt_valid();
    pkt.len = bft::Ethernet::size() + 16;
    return pkt;
}

// The Total Length is 0, so the packet bounds the headers
bft::Packet pkt_zero_len()
{
    return bft::Ethernet {} / bft::IPv4 {.tot_len = 0} /
           bft::TCP {.dport = dport};
}

// The rule needs the L4 header
void ipv4_tcp_dport(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv4_tcp_dport", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {
                            bf::Matcher(BF_MATCHER_TCP_DPORT, BF_MATCHER_EQ,
                                        bft_port_be(dport)),
                        },
                        bf_counter()),
        {
            {pkt_valid(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_end_in_ip(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_end_after_ip(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_short_ihl(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_zero_len(), BF_VERDICT_ACCEPT, {{0, 1}}},
        });
}

// The rule only needs the IPv4 header
void ipv4_proto_tcp(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP, BF_HOOK_TC_INGRESS},
        bf::Chain("ipv4_proto_tcp", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {
                            bf::Matcher(BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ,
                                        {bft::TCP::ip_proto}),
                        },
                        bf_counter()),
        {
            {pkt_valid(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_end_in_ip(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_end_after_ip(), BF_VERDICT_ACCEPT, {{0, 1}}},
            {pkt_short_ihl(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
            {pkt_zero_len(), BF_VERDICT_ACCEPT, {{0, 1}}},
        });
}

/* BPF_PROG_TEST_RUN returns EINVAL before running the TC program if the
 * frame declares IPv4 but lacks the full header. XDP can run this packet. */
void ipv4_truncated(void ** /* state */)
{
    bft::assert_prog_run(
        {BF_HOOK_XDP},
        bf::Chain("ipv4_truncated", BF_HOOK_XDP, BF_VERDICT_DROP)
            << bf::Rule(BF_VERDICT_ACCEPT,
                        {
                            bf::Matcher(BF_MATCHER_IP4_PROTO, BF_MATCHER_EQ,
                                        {bft::TCP::ip_proto}),
                        },
                        bf_counter()),
        {
            {pkt_truncated(), BF_VERDICT_DROP, {{bft::ParserDrop, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv4_tcp_dport),
        cmocka_unit_test(ipv4_proto_tcp),
        cmocka_unit_test(ipv4_truncated),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
