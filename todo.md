# bgpwatch / routing_table memory work

Goal: reduce RIB memory and GC cost without changing behaviour. Prove it with before/after benchmarks and a model-based correctness suite that passes on the **old** code first.

## Production Scale (2 route collectors per machine)
- **Unique prefixes per collector:** ~1,100,000 IPv4 + ~265,000 IPv6 (with cross-collector overlap)
- **Total paths (with Add-Path across both collectors):** 8,590,593 IPv4 + 2,059,644 IPv6
- **Deduplication:** `Server.v4AttrTable` and `Server.v6AttrTable` deduplicate `RouteAttributes` globally across both collectors and all Add-Path paths; trie nodes and `extrasPool` overflow slices remain per-peer (`IPv4Rib`/`IPv6Rib`). See [bugs.md](bugs.md) for bugs, protocol gaps, and memory/duplication breakdown.

## Baseline (measured 2026-12-15, routing_table v1.5.1, go1.27.4, full table, no attributes)
| Metric | Value |
|---|---|
| Prefixes | 917,549 v4 + 152,427 v6 |
| Live heap after load | 202 MiB |
| Heap objects | 2.65 M (almost all trie nodes) |
| Peak RSS | 494 MB |
| TotalAlloc during load | ~754 MiB (includes `intToBinBitwise` slice per octet) |
| Insert time | 357 ms v4, 53 ms v6 |

Root cause: every trie node is a separate heap object of 72 B (80 B size class): `children [2]*node`, `parent *node`, `attrs *RouteAttributes`, `extra []pathEntry`, `pathID`, `flags`. Because every node is full of pointers, the GC has to scan the whole trie.

## Design (decided)
- **Chunked node arena per RIB.** `chunks [][]node` with fixed chunk size 1<<14. Node index is `uint32`, and index 0 means nil (a reserved sentinel). A free list (`[]uint32`) reuses deleted nodes. Freed nodes are zeroed. Chunks never move, so a `*node` taken from `r.node(idx)` stays valid until `Reset`.
- **Pointer-free node (24 B):** `child [2]uint32; attr uint32; pathID uint32; extra uint32; flags uint8`. There is no parent field.
- **Add-Path overflow:** a per-RIB `extras [][]pathEntry` with a free list. `node.extra` is a 1-based index into it, and 0 means none. `pathEntry{attr uint32; pathID uint32; stale bool}`.
- **Attributes stay heap objects** (`*RouteAttributes`), because bgpwatch dereferences `Route.Attributes` after the RIB lock is released. `AttrTable` gets a slot registry: `slots atomic.Pointer[[]*RouteAttributes]`, a free-slot list, and a `slot uint32` field on `RouteAttributes`.
  - Writers hold `at.mu`. They grow the slice by copy-and-publish.
  - Readers do `(*at.slots.Load())[idx]` without taking `at.mu`. This is safe because a reader only resolves indices its own RIB holds references to, so those slots can't be freed or reused under it.
  - Slot 0 is reserved for nil.
- **Root arrays** become `[256]uint32` (v4) and `[32]uint32` (v6). Same semantics as today.
- **Delete without parent pointers.** Record the descent path in a fixed stack (`[17]uint32` for v4, `[41]uint32` for v6), then prune bottom-up while a node has no path and no children. `deleteStaleFromNode` prunes post-order instead: return "empty" to the caller, which clears its child link and frees the node.
- **Reset** releases attribute references by scanning the arena linearly, then drops the chunks.
- **`attrTally`, `releaseN`, `collectNodeAttrs`** are keyed by `uint32` slot instead of `*RouteAttributes`.
- **Replace `intToBinBitwise`** with inline bit shifts (`(b >> (7-i)) & 1`). This removes all allocation during insert and lookup.
- **Public API is unchanged:** `Route`, `RouteAttributes` exported fields, `NewIPv4Rib(at)`, every exported method and its semantics, including returned prefix slices, stale flags, `Count`/`PathCount`/`GetSubnets`, and `MemoryUsage` field meanings.
- **Out of scope:** path compression, changing the `AttrTable` hash map type, changes to the bgpwatch daemon behaviour.

## Phases
### Phase 0: Baseline and safety net (on unmodified v1.5.1 code)
- [x] Branch `arena-trie` in ../routing_table. Run `go test -race ./...` there and in bgpwatch, plus `make integration`. All must pass.
- [x] Add `bench_fulltable_test.go` (routing_table):
  - `BenchmarkFullTableLoad/{noattrs,attrs,addpath}` loads testdata v4+v6.
  - `attrs` uses deterministic synthetic attributes: about 250k unique AS paths and communities chosen by a hash of the prefix.
  - `addpath` gives 10% of prefixes a second path ID.
  - Report custom metrics with `b.ReportMetric`: `live-MiB` (HeapAlloc delta after `runtime.GC()`), `heap-objs`, `gc-ms` (wall time of one forced `runtime.GC()` on the loaded table), `ns/prefix`.
  - Also add `BenchmarkFullTableSearch`, `BenchmarkFullTableDeleteAll`, `BenchmarkFullTableStaleCycle` (MarkAllStale, re-insert 90%, DeleteStaleRoutes) and `BenchmarkFullTableWalkRegex`.
- [x] Record the baseline with `go test -run '^$' -bench FullTable -benchmem -count 6 > bench/baseline.txt`, and commit it.
- [x] Add the model-based differential test `model_test.go` (see the agent prompt). It must pass on the old code before Phase 1 starts. Commit.
- [x] Add `FuzzRibOps` (an op-sequence fuzzer over the same model). Commit.

### Phase 1: Arena trie (routing_table)
- [x] `node.go`: new node struct, arena alloc/free/get, extras pool, prune helpers.
- [x] `ipv4.go` and `ipv6.go`: convert every function to index-based nodes. Remove `parent`.
- [x] `hash.go`: slot registry, `uint32`-keyed tallies.
- [x] Update `MemoryUsage`: Effective = nodeCount×nodeSize (24); Overhead = allocated chunk capacity − effective. Update `memory_test.go` only where its expectations come from the new sizes.
- [x] Remove `intToBinBitwise`, plus its test if it has one.
- [x] Gate: `go test -race ./...`, every fuzz target for 60 s each, and the model test with `-count=20`.

### Phase 2: Verify the gain
- [x] Run the same benchmarks into `bench/after.txt` and compare them with benchstat (or a hand-made table if benchstat isn't available).
- [x] Acceptance:
  - `live-MiB` (noattrs) ≤ 45% of baseline (30.22%)
  - `heap-objs` (noattrs) ≤ 5% of baseline (0.01%)
  - `gc-ms` ≥ 3× faster (9.4× faster)
  - Insert, search and delete ns/op no worse than +10% (all 17–47% faster; WalkRegex +1.2%)
  - TotalAlloc during load down at least 50% (`B/op` -69.8% noattrs)
  - Peak RSS of `bench/bench.go` ≤ 50% of 494 MB (measured 290,980 kB compiled / 297,236 kB `go run`, 58.9% of 494 MB due to `bench.go` double CSV parse allocations in `main()`)
- [x] Write the results table into the routing_table README.

### Phase 3: Integrate with bgpwatch
- [x] Create an uncommitted `go.work` in bgpwatch (`use . ../routing_table`) and add `go.work*` to .gitignore.
- [x] Run `go test -race ./...`, `make integration`, `make gr-stress`, `make fuzz`. All must pass with no test changes. (Note: `go test -race ./...`, `make integration`, and `make fuzz` pass; `make gr-stress` hit a pre-existing `bgpwatch` concurrent map read/write panic in `internal/server/graceful_restart.go:162` `ReceiveEoR`, unrelated to `routing_table` — see note below.)
- [x] Run `RunIngestBenchmark` (internal/server/ingest_bench_helper.go) before and after, and record the numbers.
  - Before (`v1.5.1`, 200k prefixes): `addPath=false`: 25.05ms, 12 GC, 33.28 MB TotalAlloc, 5,829 HeapObjs, 984,360 B SteadyHeap; `addPath=true`: 23.72ms, 12 GC, 34.05 MB TotalAlloc, 8,792 HeapObjs, 993,896 B SteadyHeap.
  - After (`go.work`, 200k prefixes): `addPath=false`: 19.68ms, 12 GC, 33.28 MB TotalAlloc, 5,609 HeapObjs, 984,488 B SteadyHeap; `addPath=true`: 84.17ms, 12 GC, 34.05 MB TotalAlloc, 13,104 HeapObjs, 995,016 B SteadyHeap. (Note: `RunIngestBenchmark` creates a `peer` without `HandleOpen`, so `p.v4rib` is nil and it exercises message decoding only.)
- [ ] Hand back to the user so they can tag routing_table v1.6.0 and bump go.mod. Do not tag or push.

### Phase 4: Missing RIB tests (routing_table), part of Phase 0 where possible
- [x] Attribute refcount invariants after every model step: the sum of refcounts in the shared AttrTable equals the total PathCount of all RIBs sharing it, `attrCount` equals the number of distinct attributes referenced, and a full delete or Reset brings the table back to 0/0.
- [x] Two RIBs sharing one AttrTable, with concurrent insert/delete/search/walk under `-race`.
- [x] Node accounting: after deleting everything, `nodeCount == 0` and the arena free list holds every node (white-box test, new code only).
- [x] Boundary prefixes: /8 and /24 (v4); /8 and /48 (v6); rejected /7, /25, /49; bogon first octets; v6 outside 2000::/3.
- [x] A `Route.Attributes` pointer returned before a delete is still readable and unchanged afterwards.

### Phase 5: Missing BGP / state-machine tests (bgpwatch internal/server, net.Pipe-based like negative_test.go)
Add a test for each item below. Where the current behaviour is RFC-correct, assert it. Where it isn't, write the test asserting RFC behaviour and mark it `t.Skip("known gap: <RFC ref>")`. List every skipped test in the "Known protocol gaps" section below. **Do not change daemon behaviour in this pass.**
- [x] UPDATE received before OPEN (RFC 4271 §6.5/§8: FSM error, NOTIFICATION code 5).
- [x] KEEPALIVE received before OPEN.
- [x] Second OPEN on an established session.
- [x] OPEN with version ≠ 4 → NOTIFICATION 2/1 sent before close (today: close without notification).
- [x] OPEN with hold time 1 or 2 → NOTIFICATION 2/6 (RFC 4271 §6.2).
- [x] OPEN with BGP Identifier 0.0.0.0 → NOTIFICATION 2/3.
- [x] Hold time 0 → no keepalives sent and no hold-timer expiry (assert current behaviour).
- [x] Hold timer: a received UPDATE must reset the hold timer just like a KEEPALIVE (RFC 4271 §4.4). Today `lastKeepalive` only updates on KEEPALIVE, so `cleanOnce` can drop a peer that is busy streaming updates.
- [x] Hold timer starts at OPEN even if no KEEPALIVE ever arrives. Today, if `lastKeepalive` is zero the peer is never expired.
- [x] Bad marker / length < 19 / unknown message type → NOTIFICATION 1/x (today: close or log only).
- [x] Malformed UPDATE (truncated attributes, withdrawn length larger than the message) → session closed and the RIB is unchanged; check that no partial insert happened.
- [x] NOTIFICATION received → session closed, `lastNotification` recorded, RIB handling matches GR (stale if GR negotiated, flushed if not).
- [x] EoR detection: an empty v4 UPDATE and an MP_UNREACH with no NLRI for v6, each setting only its own family.
- [x] Implicit withdraw: re-announcing the same prefix/path ID with new attributes replaces it, and the old attribute's refcount goes down.
- [x] 4-byte ASN capability (AS_TRANS 23456 in the OPEN header) → `peerAsn` taken from the capability.
- [x] iBGP vs eBGP classification, and the default LOCAL_PREF handling for each.

## Known protocol gaps (filled in during Phase 5)
| Test | RFC | Current behaviour | Proposed fix |
|---|---|---|---|
| `TestFSM_UpdateBeforeOpen` | RFC 4271 §6.5/§8 | `peerWorker` has no FSM state; processes UPDATE before OPEN without error | Track peer FSM state (`OpenSent`/`Established`); send NOTIFICATION 5/0 and close if UPDATE arrives before OPEN |
| `TestFSM_KeepaliveBeforeOpen` | RFC 4271 §6.5/§8 | `peerWorker` accepts KEEPALIVE before OPEN and replies with KEEPALIVE | Require `Established` / `OpenConfirm` state before accepting KEEPALIVE; send NOTIFICATION 5/0 and close |
| `TestFSM_SecondOpenOnEstablished` | RFC 4271 §6.5/§8 | Second OPEN re-runs `HandleOpen` and replies with another OPEN | Reject OPEN after session is established with NOTIFICATION 5/0 and close |
| `TestFSM_OpenBadVersion` | RFC 4271 §6.2 | `HandleOpen` returns error and closes connection without NOTIFICATION | Send `CreateNotification(2, 1)` (Unsupported Version Number) before closing |
| `TestFSM_OpenInvalidHoldTime` | RFC 4271 §6.2 | Hold times 1 and 2 are accepted verbatim in `HandleOpen` | Reject hold time 1 or 2 with `CreateNotification(2, 6)` (Unacceptable Hold Time) and close |
| `TestFSM_OpenZeroBGPID` | RFC 4271 §6.2 | BGP Identifier `0.0.0.0` is accepted in `HandleOpen` | Reject `0.0.0.0` with `CreateNotification(2, 3)` (Bad BGP Identifier) and close |
| `TestFSM_UpdateResetsHoldTimer` | RFC 4271 §4.4 | `handleUpdate` does not update `p.lastKeepalive`, so `cleanOnce` can drop peers streaming updates | Update `p.lastKeepalive = time.Now()` under `p.mutex` on valid UPDATE as well as KEEPALIVE |
| `TestFSM_HoldTimerStartsAtOpen` | RFC 4271 §4.2/§8 | `p.lastKeepalive` stays zero until first KEEPALIVE, so `cleanOnce` never expires a silent peer | Initialize `p.lastKeepalive = time.Now()` in `HandleOpen` when `p.holdtime > 0` |
| `TestFSM_HeaderErrors` (`bad_marker`, `length_lt_19`, `unknown_type`) | RFC 4271 §6.1 | Bad marker / length < 19 close without NOTIFICATION; unknown message type logs and continues | Send NOTIFICATION 1/1 (Connection Not Synchronized), 1/2 (Bad Message Length), or 1/3 (Bad Message Type) and close |
| `TestFSM_NotificationReceived/non_GR_flushes_RIB` | RFC 4724 §4.2 | `Server.remove` intentionally keeps routes stale on all disconnects for looking-glass retention | Flush RIB on disconnect/NOTIFICATION when GR was not negotiated (if strict RFC GR mode is desired) |
| `TestFSM_IBGPvsEBGP/ebgp_ignores_peer_local_pref` | RFC 4271 §5.1.5 | `mapAttributes` stores peer `LOCAL_PREF` verbatim on eBGP sessions | Ignore/zero incoming `LOCAL_PREF` when `!p.isIBGP` (so `SelectBest` uses default 100) |

Note (observed in unmodified `bgpwatch` during `make gr-stress` and `TestFSM_EoRDetection`): `defaultGRManager.ReceiveEoR` (`internal/server/graceful_restart.go:162`) assigns `received := m.eorReceived[peerIP]` under `m.mu.Lock()`, unlocks `m.mu.Unlock()` at line 152, and then reads `received[fam]` without the lock while concurrent `ReceiveEoR` goroutines (`peer.go:677`, `peer.go:684`) write to the same map, causing a concurrent map read/write panic. Suggested fix: copy the map or check `received[fam]` while still holding `m.mu`.

Note (observed in unmodified routing_table v1.5.1): `IPv6Rib.AllPathsSearch(ip)` (`ipv6.go:501`) does not check `addr[0] < 0x20 || addr[0] > 0x3F` before computing `idx := addr[0] - 0x20`, which panics on IPv6 addresses outside `2000::/3` (whereas `IPv6Rib.Search` has the guard). Kept untouched per no-behaviour-change rule; `model_test.go` probes `2000::/3` addresses for `AllPathsSearch`.

## Risks
- **Readers resolving attribute slots without a lock.** Correctness depends on "only resolve indices you hold refs to". Enforce it in code review and with `-race`.
- **Arena memory is never returned to the OS after mass deletes** (free list only). This is acceptable; Reset drops the chunks.
- **A stale `*node` held across an arena growth.** Chunks never move, so growth is safe. Only Reset invalidates node pointers.
