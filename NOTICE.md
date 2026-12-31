# Third-Party Notices and Specification References

`pcap_ether` (`github:Blood-Libs/pcap-ether`) is an independent implementation written in pure Blood `v0.0.26` (`caps: []`, zero `unsafe`, zero I/O, zero external dependencies, compatible with native LLVM targets, the Blood BIR VM, and freestanding `wasm32-unknown-unknown`).

## Upstream Study Reference

### `etherparse`
- **Repository:** <https://github.com/JulianSchmid/etherparse>
- **Version / Commit Studied:** `0.21.2` (`bb30178b3619f8b8b96d75afe39915fbc8a8e599`, 2026-12-23)
- **Original Author / Copyright:** Julian Schmid (`info@julianschmid.name`)
- **Upstream License:** Dual-licensed under `MIT OR Apache-2.0`
- **Note:** `pcap_ether` is an independent clean-room implementation in Blood inspired by the zero-copy packet slicing, header validation semantics, RFC 1071 checksum accumulation, and packet builder design of `etherparse`, extended with streaming zero-copy classic PCAP and PCAPNG readers and writers.

## Open Network & Capture Specifications Implemented

- **IEEE 802.3** — Ethernet II frame format (`dst_mac`, `src_mac`, `ethertype`)
- **IEEE 802.1Q / IEEE 802.1ad** — Customer VLAN Tag (`0x8100`) and Provider Bridging / QinQ (`0x88A8`, legacy `0x9100`)
- **RFC 826** — Ethernet Address Resolution Protocol (ARP, IPv4-over-Ethernet Request/Reply)
- **RFC 791** — Internet Protocol Version 4 (IPv4 header, IHL options, DSCP/ECN, fragmentation flags/offset, header checksum)
- **RFC 792** — Internet Control Message Protocol for IPv4 (ICMPv4 Echo, Destination Unreachable/Next-Hop MTU, Redirect, Time Exceeded, Parameter Problem, Timestamp)
- **RFC 768** — User Datagram Protocol (UDP length, zero-length fallback, RFC 768 non-zero checksum rule)
- **RFC 793 / RFC 2018 / RFC 3168 / RFC 3540 / RFC 7323** — Transmission Control Protocol (TCP header, 9 flags incl. NS/CWR/ECE, options: EOL, NOP, MSS, Window Scale, SACK Permitted, SACK blocks, Timestamps)
- **RFC 1071** — Computing the Internet Checksum (16-bit one's complement, byte-order independence, 64-bit accumulation)
- **RFC 4302** — IP Authentication Header (AH length encoding and extension traversal)
- **RFC 8200** — Internet Protocol Version 6 (IPv6 base header, Traffic Class, Flow Label, chained extension headers: Hop-by-Hop, Routing, Fragment, Destination Options, Auth)
- **RFC 4443 / RFC 4861** — ICMPv6 (pseudo-header checksum, Echo, Packet Too Big, Neighbor Discovery flags)
- **IETF `draft-ietf-opsawg-pcap`** — PCAP Capture File Format (libpcap v2.4, LE/BE, microsecond & nanosecond magics)
- **IETF `draft-ietf-opsawg-pcapng`** — PCAP Next Generation (PCAPNG) Capture File Format (SHB auto-endian, IDB, EPB, SPB, ISB, trailing block length validation, 32-bit padded TLV option lists)
