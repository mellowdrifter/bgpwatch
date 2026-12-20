# bgpwatch

`bgpwatch` is a passive BGP collector written in Go. It accepts incoming BGP sessions, holds full IPv4 and IPv6 Internet routing tables in memory, and serves lookups and memory stats over gRPC and HTTP (`/stats`).

## Features

- Passive collector that accepts BGP sessions and never readvertises routes.
- Multi-path storage with BGP Add-Path (RFC 7911).
- Per-peer IPv4 and IPv6 RIBs backed by `github.com/mellowdrifter/routing_table` v1.6, with shared path attribute deduplication across peers.
- TCP MD5 authentication (RFC 2385) configured per peer.
- gRPC API (port 1179) and HTTP stats endpoint (`/stats`, port 1180) for exact and LPM lookups, mask distributions, origin and community queries, AS-path regex searches, and memory/dedup metrics.

## Supported RFCs

- [RFC 4271](https://tools.ietf.org/html/rfc4271) - A Border Gateway Protocol 4 (BGP-4)
- [RFC 2858](https://tools.ietf.org/html/rfc2858) - Multiprotocol Extensions for BGP-4 (IPv4/IPv6)
- [RFC 4456](https://tools.ietf.org/html/rfc4456) - BGP Route Reflection (client capability)
- [RFC 4724](https://tools.ietf.org/html/rfc4724) - Graceful Restart Mechanism for BGP
- [RFC 6793](https://tools.ietf.org/html/rfc6793) - BGP Support for Four-Octet AS Number Space
- [RFC 1997](https://tools.ietf.org/html/rfc1997) - BGP Communities Attribute
- [RFC 8092](https://tools.ietf.org/html/rfc8092) - BGP Large Communities Attribute
- [RFC 2385](https://tools.ietf.org/html/rfc2385) - Protection of BGP Sessions via the TCP MD5 Signature Option
- [RFC 7911](https://tools.ietf.org/html/rfc7911) - Advertisement of Multiple Paths in BGP (Add-Path)

## Building

Requires Go 1.27 or newer:

```bash
go build -o bgpwatch ./cmd/bgpwatch
```

## Options

```text
Usage of ./bgpwatch:
  -asn uint
        my autonomous system number (default 64533)
  -config string
        path to JSON configuration file containing peer IPs and MD5 passwords
  -endofrib
        log updates only when EoR received
  -gogc int
        set the garbage collection target percentage (default 50)
  -grpc int
        gRPC listen port (default 1179)
  -http int
        HTTP stats listen port (default 1180)
  -ignore-communities
        ignore and discard BGP communities and large communities
  -log string
        log location, stdout if not given
  -memlimit int
        set memory limit in MiB (default 3500)
  -port int
        listen port (default 179)
  -quiet
        suppress per-update logging, show only periodic stats
  -rid string
        router id (default "0.0.0.1")
```

## Routing table layout

Each peer has its own `IPv4Rib` and `IPv6Rib` so Graceful Restart (`MarkAllStale`, `DeleteStaleRoutes`, `Reset`) and per-peer lookups stay isolated. The server owns one shared `v4AttrTable` and one shared `v6AttrTable` across all peers.

`routing_table` v1.6 stores trie nodes in chunked noscan arenas (16,384 nodes per chunk, 24 bytes per node) with no Go pointers, so Go's garbage collector skips the tries. Each node holds its first path inline and spills extra Add-Path entries into a per-RIB `extrasPool` of 12-byte pointer-free structs. Path attributes (AS path, communities, large communities, local pref) live once in the shared `AttrTable` and are referenced by a 4-byte `uint32` slot index resolved lock-free via `atomic.Pointer[[]*RouteAttributes]`.

On dual-collector production servers carrying about 1.10M IPv4 and 265k IPv6 prefixes per collector (roughly 21.4M total paths with Add-Path), each per-peer trie takes about 55 MiB (IPv4) and 24 MiB (IPv6), and the shared attribute tables deduplicate IPv4 by about 14.7x (93% savings) and IPv6 by about 8.3x (88% savings).

For the full memory layout, parentless pruning, and benchmarks, see [arena-trie-architecture.md](https://github.com/mellowdrifter/routing_table/blob/master/docs/arena-trie-architecture.md) in the `routing_table` repository.

## Author

Darren O'Connor

## License

Apache 2.0. See [LICENSE](LICENSE).
