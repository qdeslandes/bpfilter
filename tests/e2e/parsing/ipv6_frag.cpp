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
 * packet. The other fragments don't start with the L4 header: the rules on the
 * L4 header don't apply to them, so the policy decides.
 *
 * Each chain drops the packets that its rule matches: rule 0 counts them. The
 * policy accepts the other packets. */

constexpr uint16_t dport = 22;

// First fragment with the whole TCP header
bft::Packet pkt_first_frag()
{
    return bft::Ethernet {} / bft::IPv6 {} / bft::IPv6Fragment {.more = true} /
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
            {pkt_next_frag(), BF_VERDICT_ACCEPT, {{bft::Policy, 1}}},
        });
}

} // namespace

int main()
{
    const CMUnitTest tests[] = {
        cmocka_unit_test(ipv6_frag_tcp_dport),
        cmocka_unit_test(ipv6_frag_nexthdr_tcp),
    };

    return cmocka_run_group_tests(tests, bft_e2e_setup, bft_e2e_teardown);
}
