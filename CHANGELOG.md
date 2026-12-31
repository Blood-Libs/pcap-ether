# Changelog

All notable changes to `pcap_ether` are documented in this file.

## [0.1.0] - 2026-12-31

### Added
- **Zero-allocation packet dissector (`packet.blood`):** single-pass `dissect_ethernet` and `dissect_ip` returning compact stack-allocated `ParsedPacket` + `PayloadRange` offsets (`@budget(max_heap_allocs: 0)` proven), plus `verify_checksums`.
- **Link layer (`ether.blood`):** Ethernet II, IEEE 802.1Q / 802.1ad QinQ VLAN tags (up to 2 stacked tags), and Ethernet+IPv4 ARP Request/Reply parsers and serializers.
- **Internet layer (`ip.blood`):** IPv4 (IHL `5..=15` with options, DSCP/ECN, DF/MF/fragment offset, IPv4 AH, RFC 1071 header checksum) and IPv6 (Traffic Class, Flow Label, branchless extension header detection, chained `HopByHop`/`Routing`/`Fragment`/`DestinationOptions`/`Auth` traversal with anti-DoS cap `MAX_IPV6_EXT_HEADERS = 16`, `Ipv6ExtCursor`, and `parse_ipv6_fragment`).
- **Transport layer (`transport.blood`):** TCP (all 9 flags including NS/CWR/ECE, zero-alloc `TcpOptionsCursor` supporting `EOL`/`NOP`/`MSS`/`WindowScale`/`SackPermitted`/`Sack`/`Timestamp`/`Unknown`, IPv4/IPv6 pseudo-header checksums), UDP (zero-length fallback, RFC 768/8200 checksums), ICMPv4, and ICMPv6 (typed kinds + RFC 4443 pseudo-header checksum).
- **RFC 1071 Internet Checksum (`checksum.blood`):** branchless 64-bit word accumulation (`std.bytes.load_u64_le`, 8 bytes/step) via `ChecksumAcc`, `internet_checksum`, and IPv4/IPv6 pseudo-header helpers.
- **Packet builder (`builder.blood`):** fluent `PacketBuilder` and `encode_tcp_options` with automatic EtherTypes, header lengths, IPv6 extension chaining, and RFC 1071 checksums.
- **Classic PCAP (`pcap.blood`):** zero-allocation `PcapReader` and `PcapWriter` supporting all 4 magic variants (LE/BE × microseconds/nanoseconds).
- **PCAPNG (`pcapng.blood`):** zero-allocation `PcapngReader`, `PcapngOptionsCursor`, and `PcapngWriter` supporting SHB (auto-endian & multi-section switching), IDB, EPB, SPB, ISB, unknown block skipping, trailing block length validation, and 32-bit padded TLV option lists.
- **Test & verification suites:** unit tests (`packet_tests.blood`, `pcap_tests.blood`), `@budget(max_heap_allocs: 0)` proofs and `std.Tape` property/fuzz tests (`property_budget_tests.blood`), and GitHub Actions CI workflow.
