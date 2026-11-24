Malformed packets
=================

XDP and TC ingress chains see packets before the kernel validates them. A packet can announce a length that doesn't match its content, or a header can end after the packet. What does bpfilter do with such packets?

bpfilter reads headers from the packet's bytes and uses the IPv4 Total Length and IPv6 Payload Length to bound header reads. It leaves validation of some other length fields to the kernel.

The parser checks these requirements before evaluating rules, even if the chain has no header matchers. A parser drop increments the chain's ``parser-drop`` counter (see :doc:`../how-to/inspect`).

Dropped by bpfilter
-------------------

On every packet hook, bpfilter drops:

- The packets shorter than the fixed IPv4 header (20 bytes) or IPv6 header (40 bytes).
- The IPv4 packets with an IHL below 5: their transport header would start inside the IPv4 header.
- The IPv6 packets whose extension headers or parsed transport headers extend past the packet or the IPv6 Payload Length. The same bounds apply to fragments.
- The IPv4 packets whose IPv4 header or parsed transport header extends past the Total Length. The same bound applies to fragments. For possible BIG TCP packets, bpfilter uses the packet bounds when Total Length is zero, the packet carries unfragmented TCP, and the IPv4 datagram exceeds 65,535 bytes.
- The IPv6 packets with a zero Payload Length, an initial Hop-by-Hop Options header, and a Fragment Header. IPv6 jumbograms cannot contain a Fragment Header.
- The IPv6 packets with a Mobility Header whose Payload Proto isn't No Next Header (59). RFC 6275 requires the Mobility Header to be the last header, and Linux drops these packets too.
- The IPv6 packets with a Hop-by-Hop Options header after another extension header. RFC 8200 requires it to follow the IPv6 header immediately, so it can appear only once.
- The IPv6 packets with more than 12 extension headers that bpfilter must walk to find the transport protocol.
- The TCP, UDP, ICMP, and ICMPv6 packets shorter than their transport header: 20 bytes for TCP, and 8 bytes for the others. This includes an IPv4 header (``IHL * 4``) or an IPv6 extension header that ends after the packet. Linux drops such a packet too, unless it's the first fragment of an IPv4 packet: then, it reassembles the packet, which the rules on the transport header fields would not filter.

On XDP and TC, bpfilter also drops:

- The frames shorter than the Ethernet header (14 bytes).
- The frames with a truncated VLAN tag, or with more than 16 tags.

Checks handled by Linux
-----------------------

The tables compare bpfilter's parser behavior with Linux receive processing on a host without a firewall. XDP and TC ingress run before Linux performs the IPv4 and IPv6 input checks. Linux checks TCP and UDP later during local delivery, so a Netfilter input chain can also see packets with those transport header errors.

.. list-table:: IPv4
    :header-rows: 1
    :widths: 4 4 4

    * - Packet
      - bpfilter
      - Linux
    * - Version is not 4
      - Parses the packet as IPv4.
      - Drops the packet.
    * - Invalid header checksum
      - Doesn't check the checksum.
      - Drops the packet.
    * - Total Length larger than the packet
      - Parses the headers that fit in the packet.
      - Drops the packet.
    * - Total Length shorter than the packet, after the transport header (e.g. Ethernet padding)
      - Parses the headers within the Total Length.
      - Removes the bytes after the Total Length. The transport header is the same.

.. list-table:: IPv6
    :header-rows: 1
    :widths: 4 4 4

    * - Packet
      - bpfilter
      - Linux
    * - Version is not 6
      - Parses the packet as IPv6.
      - Drops the packet.
    * - Payload Length larger than the packet
      - Parses the headers that fit in the packet.
      - Drops the packet.
    * - Payload Length shorter than the packet, after the transport header
      - Parses the headers within the payload.
      - Removes the bytes after the payload. The headers are the same.
    * - Payload Length is 0
      - Uses the packet bounds for a possible jumbogram when Hop-by-Hop Options comes first. Otherwise, treats the payload as empty.
      - Validates the Jumbo Payload option in Hop-by-Hop Options when present and trims the payload to the length declared there. Without an initial Hop-by-Hop Options header, Linux treats the payload as empty.

.. list-table:: Transport layer
    :header-rows: 1
    :widths: 4 4 4

    * - Packet
      - bpfilter
      - Linux
    * - TCP Data Offset below 5, or ending after the packet
      - Reads the ports and flags from the first 20 bytes.
      - Drops the packet.
    * - UDP Length different from the IP payload length
      - Reads the ports from the first 8 bytes.
      - Drops the packet if the UDP Length is larger than the payload or shorter than 8 bytes. Otherwise, removes the bytes after the UDP Length: the ports are the same.

Fragments
---------

bpfilter doesn't reassemble IP fragments. Matchers on transport header fields (``tcp.*``, ``udp.*``, ``icmp.*``, ``icmpv6.*``, ``meta.sport``, ``meta.dport``) can match the first fragment when the transport header is present. For IPv4, ``ip4.proto`` and ``meta.l4_proto`` read the Protocol field in every fragment. For IPv6, ``meta.l4_proto`` uses the Fragment header's Next Header field on subsequent fragments. That field can identify an extension header that is only present in the first fragment. ``ip6.nexthdr`` checks the extension headers the parser walked when the rule names an extension header. For transport protocols, it uses the same protocol value as ``meta.l4_proto``.

Filter the first fragment to filter the packet: Linux discards the fragments of a packet it can't reassemble. XDP, TC, and Netfilter chains that run before defragmentation see each fragment, cgroup ingress chains see the reassembled packet.

Limitations
-----------

- **Overlapping fragments**: bpfilter doesn't detect a fragment that overlaps the first one to replace a part of its transport header, such as the TCP flags (RFC 3128). Linux discards every fragment of a packet when two of them overlap. A chain that filters packets forwarded to a host that accepts overlapping fragments doesn't protect this host from them.
- **Redirection**: a packet redirected by a chain to another interface skips the checks of the host's network stack. The receiving host validates it.
- **Raw sockets**: they receive a copy of the packet before the transport layer checks it.
- **Egress**: the kernel builds the packets sent by the host. A process with ``CAP_NET_RAW`` can send malformed packets. The receiving host validates them.
