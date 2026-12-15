# Known Bugs, Protocol Gaps, and Production Scale Notes

> **Status:** Documented only — **no fixes applied yet** (per investigation/testing pass).

---

## 1. Runtime & Concurrency Bugs

### 1.1 Concurrent map read/write panic in `defaultGRManager.ReceiveEoR` (`bgpwatch`)
- **Location:** `internal/server/graceful_restart.go:146-165` (callers at `internal/server/peer.go:677,684`)
- **Severity:** Fatal crash (`fatal error: concurrent map read and map write`)
- **Trigger / Reproduction:**
  - `make gr-stress` (`TestGracefulRestart_Randomized -count=5`)
  - Sending IPv4 EoR and IPv6 EoR back-to-back on the same session (`TestFSM_EoRDetection` when run sequentially on one peer under `-race`)
- **Cause:**
  `peer.processRibUpdates` spawns separate goroutines for IPv4 EoR (`peer.go:677`) and IPv6 EoR (`peer.go:684`). Inside `ReceiveEoR`:
  1. `m.mu.Lock()` guards writing `m.eorReceived[peerIP][family] = true` and copies the map reference `received := m.eorReceived[peerIP]`.
  2. `m.mu.Unlock()` runs at line 152.
  3. Line 162 reads `received[fam]` without holding `m.mu`, racing with any concurrent `ReceiveEoR` or `ProcessCapExchange` writing to `m.eorReceived[peerIP]`.
- **Proposed Fix:** Compute `allReceived` (or copy the small family map) while still holding `m.mu`, before calling `m.mu.Unlock()`.

### 1.2 `IPv6Rib.AllPathsSearch` out-of-range panic (`routing_table`)
- **Location:** `../routing_table/ipv6.go` (`IPv6Rib.AllPathsSearch`)
- **Severity:** Runtime panic (index out of range)
- **Trigger / Reproduction:** Calling `AllPathsSearch(ip)` with any IPv6 address outside `2000::/3` (e.g., `::1`, `fe80::1`, `4000::1`).
- **Cause:** `AllPathsSearch` computes `idx := addr[0] - 0x20` and indexes `r.root[idx]` (`[32]uint32`) without first checking `if addr[0] < 0x20 || addr[0] > 0x3F { return nil }` (unlike `IPv6Rib.Search`, which has the guard).
- **Proposed Fix:** Add `if addr[0] < 0x20 || addr[0] > 0x3F { return nil }` at the top of `IPv6Rib.AllPathsSearch`.

### 1.3 `RunIngestBenchmark` skips RIB insertion (`bgpwatch`)
- **Location:** `internal/server/ingest_bench_helper.go:37-47`
- **Severity:** Benchmark accuracy bug
- **Cause:** `RunIngestBenchmark` constructs `&peer{...}` directly without running `HandleOpen` or initializing `p.v4rib`. In `peer.processRibUpdates` (`peer.go:625`), `p.v4rib != nil` is false, so `RunIngestBenchmark` logs `Routes: 0 IPv4, 0 IPv6` and only benchmarks wire framing/decoding rather than actual RIB insertion.
- **Proposed Fix:** Initialize `p.v4rib = routing_table.NewIPv4Rib(srv.v4AttrTable)` (or perform an OPEN handshake) in `RunIngestBenchmark`.

### 1.4 `bgp.CreateOpen` nil-pointer dereference if `p == nil` (`bgpwatch`)
- **Location:** `internal/bgp/encode.go:130,151`
- **Severity:** Panic if called with `p == nil`
- **Cause:** `createParameters` checks `if p != nil` at line 130, then unconditionally iterates `for _, a := range p.AddrFamilies` at line 151.
- **Proposed Fix:** Guard lines 151–167 with `if p != nil` (or default `p` at the top of `createParameters`).

---

## 2. BGP Protocol / RFC Gaps (`internal/server/fsm_test.go`)

All items below have tests in `internal/server/fsm_test.go` marked `t.Skip("known gap: ...")` asserting RFC-compliant behaviour.

| Test | RFC | Current behaviour | Proposed fix |
|---|---|---|---|
| `TestFSM_UpdateBeforeOpen` | RFC 4271 §6.5/§8 | `peerWorker` has no FSM state; processes UPDATE before OPEN without error | Track peer FSM state (`OpenSent`/`Established`); send NOTIFICATION 5/0 and close if UPDATE arrives before OPEN |
| `TestFSM_KeepaliveBeforeOpen` | RFC 4271 §6.5/§8 | `peerWorker` accepts KEEPALIVE before OPEN and replies with KEEPALIVE | Require `OpenConfirm`/`Established` before accepting KEEPALIVE; send NOTIFICATION 5/0 and close |
| `TestFSM_SecondOpenOnEstablished` | RFC 4271 §6.5/§8 | Second OPEN re-runs `HandleOpen` and replies with another OPEN | Reject OPEN after session is established with NOTIFICATION 5/0 and close |
| `TestFSM_OpenBadVersion` | RFC 4271 §6.2 | `HandleOpen` returns error and closes connection without NOTIFICATION | Send `CreateNotification(2, 1)` (Unsupported Version Number) before closing |
| `TestFSM_OpenInvalidHoldTime` | RFC 4271 §6.2 | Hold times 1 and 2 are accepted verbatim in `HandleOpen` | Reject hold time 1 or 2 with `CreateNotification(2, 6)` (Unacceptable Hold Time) and close |
| `TestFSM_OpenZeroBGPID` | RFC 4271 §6.2 | BGP Identifier `0.0.0.0` is accepted in `HandleOpen` | Reject `0.0.0.0` with `CreateNotification(2, 3)` (Bad BGP Identifier) and close |
| `TestFSM_UpdateResetsHoldTimer` | RFC 4271 §4.4 | `handleUpdate` does not update `p.lastKeepalive`, so `cleanOnce` can drop peers streaming updates | Update `p.lastKeepalive = time.Now()` under `p.mutex` on valid UPDATE as well as KEEPALIVE |
| `TestFSM_HoldTimerStartsAtOpen` | RFC 4271 §4.2/§8 | `p.lastKeepalive` stays zero until first KEEPALIVE, so `cleanOnce` never expires a silent peer | Initialize `p.lastKeepalive = time.Now()` in `HandleOpen` when `p.holdtime > 0` |
| `TestFSM_HeaderErrors` (`bad_marker`, `length_lt_19`, `unknown_type`) | RFC 4271 §6.1 | Bad marker / length < 19 close without NOTIFICATION; unknown message type logs and continues | Send NOTIFICATION 1/1 (Connection Not Synchronized), 1/2 (Bad Message Length), or 1/3 (Bad Message Type) and close |
| `TestFSM_NotificationReceived/non_GR_flushes_RIB` | RFC 4724 §4.2 | `Server.remove` intentionally keeps routes stale on all disconnects for looking-glass retention | Flush RIB on disconnect/NOTIFICATION when GR was not negotiated (if strict RFC GR mode is desired) |
| `TestFSM_IBGPvsEBGP/ebgp_ignores_peer_local_pref` | RFC 4271 §5.1.5 | `mapAttributes` stores peer `LOCAL_PREF` verbatim on eBGP sessions | Ignore/zero incoming `LOCAL_PREF` when `!p.isIBGP` (so `SelectBest` uses default 100) |

---

## 3. Production Scale & Memory Duplication Analysis

### Real Production Numbers (per `bgpwatch` instance)
- **Peers:** 2 route collectors per machine
- **Unique prefixes per collector:** ~1,100,000 IPv4 + ~265,000 IPv6
- **Total paths (with Add-Path across both collectors):** 8,590,593 IPv4 + 2,059,644 IPv6 (~7.8× path-to-prefix fan-out across Add-Path + collector overlap)

### What is Deduplicated vs. Duplicated Today
1. **Path Attributes (`v4AttrTable`, `v6AttrTable`):** **Globally deduplicated across all peers, prefixes, and Add-Path paths.**
   - `Server.New` creates one shared `v4AttrTable` and one shared `v6AttrTable` (`internal/server/server.go:68-69`).
   - All 8.59M IPv4 paths point (via 4-byte `slot uint32`) to the single deduplicated `*RouteAttributes` entry in `v4AttrTable`; all 2.06M IPv6 paths share `v6AttrTable`.
   - You can read the exact live deduplication ratio from `GetStats` / `/stats` (`internal/server/grpc.go:131-141`): compare `PathCount` (`8,590,593` v4 / `2,059,644` v6) against `UniqueAttributes` (`AttrTable.Len()` hash buckets; note `grpc.go` currently adds `AttributeCount()` into each peer's stats even though the table is shared, and `totalPeerRam` counts `AttrTable` RAM once per peer).
2. **Trie Structure (per-peer `IPv4Rib` / `IPv6Rib`):** **Per-peer (not shared across the 2 collectors).**
   - Each collector has its own `p.v4rib` and `p.v6rib` so per-peer Graceful Restart (`MarkAllStale`, `DeleteStaleRoutes`, `Reset`) and per-peer lookups stay isolated.
   - Because each collector has ~1.1M v4 + ~265k v6 prefixes (with overlap between collectors), the trie nodes themselves exist once per collector (~2.65M–3.2M nodes per collector for v4+v6).
   - **Impact of the arena trie refactor (`routing_table`):**
     - Node size dropped from **72 B (80 B malloc class, pointer-heavy)** to **24 B (pointer-free `noscan`)**.
     - Across 2 collectors (~6M nodes total), trie node memory drops from ~**480 MiB (with ~6M GC-scanned heap objects)** to ~**144 MiB (0 heap objects per node, zero GC scan)**.
3. **Add-Path Overflow (`extrasPool`):** **Per-prefix per-peer.**
   - Each node stores 1 path inline (`pathID`, `attr`, `flags`). The remaining ~6.4M v4 paths and ~1.5M v6 paths across the two collectors sit in `extrasPool` `[]pathEntry` slices.
   - Each `pathEntry` shrank from **16 B (with `*RouteAttributes` pointer)** to **12 B (pointer-free `noscan`)**:
     - Across ~7.9M overflow paths (v4+v6), that is ~95 MiB of `pathEntry` data (down from ~126 MiB, and no longer scanned by the GC), plus ~2.7M small slice headers (if every prefix uses Add-Path across 2 collectors).
4. **Known `grpc.go` stats accounting quirk:**
   - In `internal/server/grpc.go:128-145`, `totalPeerRam` sums `pmem.RouteAttributesEffective + pmem.RouteAttributesOverhead` for every peer's `v4rib` and `v6rib`, even though `v4AttrTable` and `v6AttrTable` are shared across all peers. With 2 peers, `UniqueAttributes` and `RouteAttributes*` RAM are reported twice in the aggregate `totalPeerRam` figure.
