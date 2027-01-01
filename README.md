# `pcap_ether` (`Blood-Libs/pcap-ether`)

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/pcap-ether/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/pcap-ether/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-mit.svg" alt="MIT"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/pcap-ether@v0.1.0 --name pcap_ether`
> **Docs & Benchmarks:** [blood-libs.github.io/pcap-ether/](https://blood-libs.github.io/pcap-ether/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Core, Math & Systems

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.042 ms | 0.039 ms | Rust 1.06× faster |
| WASM32 `Oz` gz | 5.1 KiB | 11.4 KiB | -55% |
| Native ELF / RSS | 151.2 KiB / 1856 KiB | 310.2 KiB / 2260 KiB | -51% ELF |
| LLVM Tests | 15/15 passed (1.22s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

Zero-copy network packet dissector/builder (**Ethernet II, 802.1Q/802.1ad QinQ VLAN, ARP, IPv4, IPv6 + extension headers, TCP + options, UDP, ICMPv4, ICMPv6**) and streaming **PCAP & PCAPNG** reader/writer in pure **Blood `v0.0.26`**.

- **`caps: []`**, **`0 unsafe`**, **`0` external dependencies** (Blood `std` only), **zero disk/network I/O**
- **`@budget(max_heap_allocs: 0)` proven** on `dissect_ethernet`, `dissect_ip`, `verify_checksums`, `TcpOptionsCursor`, `Ipv6ExtCursor`, `PcapReader`, `PcapngReader`, and `PcapngOptionsCursor`
- Compatible with **native LLVM**, the **Blood BIR VM**, and **freestanding `wasm32-unknown-unknown`** (`0` host imports)
- Fast RFC 1071 Internet Checksum using branchless 64-bit word accumulation (`std.bytes.load_u64_le`, 8 bytes/step)

## Installation

Add `pcap_ether` in `package.blood`:

```blood
Package {
    name: "my_app"
    src: "."
    deps: [
        Dep { name: "pcap_ether", source: .Git { url: "https://github.com/Blood-Libs/pcap-ether.git", tag: "v0.1.0" }, caps: [] }
    ]
    caps: []
}
```

## Quick Examples

### 1. Build, Dissect (Zero-Alloc), and Verify Checksums

```blood
let tcp_opts: Vec<u8> = pcap_ether.encode_tcp_options([
    .Mss(1460u16),
    .SackPermitted,
    .Timestamp { ts_val: 1000u32, ts_ecr: 0u32 },
    .Noop,
    .WindowScale(7u8),
])?

let frame: Vec<u8> = pcap_ether.PacketBuilder.ethernet2(
        [0x02u8, 0x11u8, 0x22u8, 0x33u8, 0x44u8, 0x55u8],
        [0x06u8, 0xAAu8, 0xBBu8, 0xCCu8, 0xDDu8, 0xEEu8],
    )
    .vlan(100u16, 3u8, false)
    .ipv4([10u8, 0u8, 1u8, 42u8], [192u8, 168u8, 50u8, 9u8], 64u8)
    .tcp(54321u16, 443u16, 1u32, 0u32, pcap_ether.TCP_FLAG_SYN, 65535u16)
    .tcp_options(tcp_opts.view_of())
    .build([0x48u8, 0x69u8])?

let pkt: pcap_ether.ParsedPacket = pcap_ether.dissect_ethernet(frame.view_of())?
assert pcap_ether.verify_checksums(pkt, frame.view_of())
assert pkt.vlans.outer_vid() == .Some(100u16)
```

### 2. Stream Classic PCAP or PCAPNG with Zero Heap Allocations

```blood
let reader: pcap_ether.PcapReader = pcap_ether.PcapReader.open(pcap_bytes)?
while true {
    let .Some(rec) = reader.next_record(pcap_bytes)? else { break }
    let frame: [u8] = pcap_bytes[rec.data_range.start..rec.data_range.end()]
    let pkt: pcap_ether.ParsedPacket = pcap_ether.dissect_ethernet(frame)?
    let _ = pcap_ether.verify_checksums(pkt, frame)
}
```

## Parity & Coverage Matrix

| Feature / Protocol | `pcap_ether` `v0.1.0` | Notes |
|---|---|---|
| Ethernet II (`dst_mac`, `src_mac`, `ethertype`) | Full (parse + build) | Zero-alloc, single-pass |
| 802.1Q / 802.1ad QinQ VLAN tags (`0x8100`/`0x88A8`/`0x9100`) | Full (up to 2 stacked tags) | PCP, DEI, 12-bit VID, inner EtherType |
| ARP (IPv4-over-Ethernet Request/Reply) | Full (parse + build) | Validates `hlen == 6 && plen == 4` |
| IPv4 (IHL `5..=15`, options, DSCP/ECN, DF/MF/frag, AH, RFC 1071) | Full (parse + build + verify) | Trims trailing Ethernet padding via `total_len` |
| IPv6 (TC, Flow Label, chained extensions, anti-DoS cap `16`) | Full (parse + build + cursor) | `HopByHop`, `Routing`, `Fragment`, `DestOptions`, `Auth` |
| TCP (all 9 flags incl. NS/CWR/ECE, options cursor, pseudo-header checksum) | Full (parse + build + verify) | `EOL`, `NOP`, `MSS`, `WindowScale`, `SackPermitted`, `Sack` (1–4), `Timestamp`, `Unknown` |
| UDP (zero-length fallback, IPv4/IPv6 pseudo-header checksum) | Full (parse + build + verify) | Enforces `0 -> 0xFFFF` & rejects IPv6 `checksum == 0` |
| ICMPv4 & ICMPv6 (typed kinds, Echo/MTU/NDP helpers, checksums) | Full (parse + build + verify) | ICMPv4 Timestamp 20-byte check; ICMPv6 pseudo-header |
| Single-Pass Dissector (`dissect_ethernet`, `dissect_ip`) | Full (`0` heap allocs) | Proven with `@budget(max_heap_allocs: 0)` |
| Classic PCAP (`PcapReader` / `PcapWriter`) | Full (LE/BE × us/ns) | All 4 libpcap magics; `0` heap allocs on read |
| PCAPNG (`PcapngReader` / `PcapngWriter` / `PcapngOptionsCursor`) | Full (SHB/IDB/EPB/SPB/ISB) | Auto-endian SHB, multi-section switch, trailing len check, 32-bit padded TLV options |

## Known Limitations (Phase 2 Candidates)

- Linux SLL (`LINKTYPE_LINUX_SLL`), MACsec (`802.1AE`), and IGMP v1–v3 slicing are not yet implemented.
- Stateful IPv4/IPv6 fragment reassembly (`defrag`) is out of scope for `v0.1.0`; fragmented packets are safely flagged (`is_fragmented` / `fragmented`) without attempting transport parsing.
- Non-Ethernet/non-IPv4 ARP address lengths (`hlen != 6 || plen != 4`) currently return `.InvalidArpHeader`.

## Verification

```sh
blood check
blood lint
blood test --engine vm
```

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `etherparse` 0.21.2 using identical fixtures, identical FNV-1a 64-bit output checksums (`2219288802609957995`), ABBA interleaving, and `5×` liveness gates. Full harness and all 108 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 108-pcap-ether Benchmark Workload (Zero-Copy Ethernet II / VLAN / IPv4 / IPv6 / ARP / TCP / UDP / ICMP Packet Dissection)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.042 ms/call | 0.039 ms/call | Rust 1.06× faster |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1856 KiB | 2260 KiB | -18% |
| **Native ELF binary** (stripped release) | 151.2 KiB | 310.2 KiB | -51% |
| **Release build time** (cold) | 1.7s | 3.8s | 2.2× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.058 ms/call | 0.070 ms/call | **Blood 1.22× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 13.1 KiB / **5.6 KiB** | 28.1 KiB / 11.3 KiB | -51% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 11.1 KiB / **5.1 KiB** | 27.1 KiB / 11.4 KiB | -55% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=15 executed=15 passed=15 failed=0 skipped=0 refused=0` (1.22s) | — | 0 failed, 0 refused |

> **Honest note:** Rust leads **1.06×** natively (`0.042 ms` vs `0.039 ms`) and **Blood is 1.22× faster in WASM32** (-55% `Oz` gz), with `0 unsafe`, `caps: []`, -51% native ELF, and -18% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## License & Credits

Licensed under the [MIT License](LICENSE). See [NOTICE.md](NOTICE.md) for upstream `etherparse` (`MIT OR Apache-2.0`) and IEEE/RFC/IETF specification credits.
