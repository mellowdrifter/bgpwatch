package server

import (
	"encoding/json"
	"math"
	"net/netip"
	"strings"
	"testing"

	"github.com/mellowdrifter/routing_table"
)

func TestCollectStatsDualStack(t *testing.T) {
	s := New(Config{})

	v4rib := routing_table.NewIPv4Rib(s.v4AttrTable)
	v6rib := routing_table.NewIPv6Rib(s.v6AttrTable)

	attrs := &routing_table.RouteAttributes{
		LocalPref: 100,
		AsPath:    []uint32{64500, 15169},
	}

	v4rib.Insert(routing_table.Route{
		Prefix:     netip.MustParsePrefix("192.0.2.0/24"),
		Attributes: attrs,
	})
	v6rib.Insert(routing_table.Route{
		Prefix:     netip.MustParsePrefix("2001:db8::/32"),
		Attributes: attrs,
	})

	p := &peer{
		ip:    "192.0.2.1",
		v4rib: v4rib,
		v6rib: v6rib,
	}
	p.status.Store(uint32(StatusEstablished))

	s.peers = []*peer{p}

	stats := s.collectStats()

	peerName := s.getPeerName(p)
	ps, ok := stats.PeerStats[peerName]
	if !ok {
		t.Fatalf("expected stats for peer %s", peerName)
	}

	if ps.PrefixCount != 2 {
		t.Errorf("PrefixCount = %d, want 2 (1 v4 + 1 v6)", ps.PrefixCount)
	}

	if ps.PathCount != 2 {
		t.Errorf("PathCount = %d, want 2 (1 v4 + 1 v6)", ps.PathCount)
	}

	if ps.RibRamBytes == 0 {
		t.Errorf("RibRamBytes should be > 0")
	}

	if stats.TotalPeerRibRamBytes == 0 {
		t.Errorf("TotalPeerRibRamBytes should be > 0")
	}
}

func TestCollectStatsAttrDedup(t *testing.T) {
	s := New(Config{})

	attrA := &routing_table.RouteAttributes{
		LocalPref:   100,
		AsPath:      []uint32{64500, 15169},
		Communities: []uint32{65000<<16 | 1},
	}
	attrB := &routing_table.RouteAttributes{
		LocalPref: 200,
		AsPath:    []uint32{64501, 13335},
	}

	p1v4 := routing_table.NewIPv4Rib(s.v4AttrTable)
	p2v4 := routing_table.NewIPv4Rib(s.v4AttrTable)
	p1v6 := routing_table.NewIPv6Rib(s.v6AttrTable)
	p2v6 := routing_table.NewIPv6Rib(s.v6AttrTable)

	// 6 total v4 paths sharing 2 unique attribute sets (ratio 3.0, 66.67% savings).
	p1v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), PathID: 1, Attributes: attrA})
	p1v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), PathID: 2, Attributes: attrB})
	p1v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), PathID: 1, Attributes: attrA})
	p2v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), PathID: 1, Attributes: attrA})
	p2v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("203.0.113.0/24"), PathID: 1, Attributes: attrA})
	p2v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("203.0.113.0/24"), PathID: 2, Attributes: attrB})

	// 4 total v6 paths sharing 1 unique attribute set (ratio 4.0, 75% savings).
	p1v6.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("2001:db8:1::/48"), PathID: 1, Attributes: attrA})
	p1v6.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("2001:db8:2::/48"), PathID: 1, Attributes: attrA})
	p2v6.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("2001:db8:1::/48"), PathID: 1, Attributes: attrA})
	p2v6.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("2001:db8:3::/48"), PathID: 1, Attributes: attrA})

	p1 := &peer{ip: "192.0.2.1", v4rib: p1v4, v6rib: p1v6}
	p2 := &peer{ip: "192.0.2.2", v4rib: p2v4, v6rib: p2v6}
	p1.status.Store(uint32(StatusEstablished))
	p2.status.Store(uint32(StatusEstablished))
	s.peers = []*peer{p1, p2}

	stats := s.collectStats()

	v4 := stats.GetIpv4AttrDedup()
	if v4 == nil || v4.TotalPaths != 6 || v4.UniqueAttributes != 2 {
		t.Fatalf("v4 dedup = %+v, want TotalPaths=6 UniqueAttributes=2", v4)
	}
	if math.Abs(v4.DedupRatio-3.0) > 1e-9 {
		t.Errorf("v4 DedupRatio = %v, want 3.0", v4.DedupRatio)
	}
	if math.Abs(v4.SavingsPercent-(200.0/3.0)) > 1e-6 {
		t.Errorf("v4 SavingsPercent = %v, want 66.666...", v4.SavingsPercent)
	}
	if v4.StoredBytes == 0 || v4.EstimatedUnsharedBytes != v4.StoredBytes*3 {
		t.Errorf("v4 bytes = stored %d / unshared %d, want unshared == 3*stored", v4.StoredBytes, v4.EstimatedUnsharedBytes)
	}

	v6 := stats.GetIpv6AttrDedup()
	if v6 == nil || v6.TotalPaths != 4 || v6.UniqueAttributes != 1 {
		t.Fatalf("v6 dedup = %+v, want TotalPaths=4 UniqueAttributes=1", v6)
	}
	if math.Abs(v6.DedupRatio-4.0) > 1e-9 || math.Abs(v6.SavingsPercent-75.0) > 1e-6 {
		t.Errorf("v6 ratio/savings = %v / %v, want 4.0 / 75.0", v6.DedupRatio, v6.SavingsPercent)
	}
	if v6.StoredBytes == 0 || v6.EstimatedUnsharedBytes != v6.StoredBytes*4 {
		t.Errorf("v6 bytes = stored %d / unshared %d, want unshared == 4*stored", v6.StoredBytes, v6.EstimatedUnsharedBytes)
	}

	// Verify /stats JSON output includes the dedup blocks.
	raw, err := json.Marshal(stats)
	if err != nil {
		t.Fatalf("json.Marshal(stats): %v", err)
	}
	js := string(raw)
	for _, key := range []string{`"ipv4_attr_dedup"`, `"ipv6_attr_dedup"`, `"dedup_ratio"`, `"savings_percent"`} {
		if !strings.Contains(js, key) {
			t.Errorf("JSON stats missing %s: %s", key, js)
		}
	}
}

func TestCollectStatsSharedAttrAccounting(t *testing.T) {
	s := New(Config{})

	attrA := &routing_table.RouteAttributes{
		LocalPref:   100,
		AsPath:      []uint32{64500, 15169},
		Communities: []uint32{65000<<16 | 1},
	}
	attrB := &routing_table.RouteAttributes{
		LocalPref: 200,
		AsPath:    []uint32{64501, 13335},
	}

	p1v4 := routing_table.NewIPv4Rib(s.v4AttrTable)
	p2v4 := routing_table.NewIPv4Rib(s.v4AttrTable)
	p1v6 := routing_table.NewIPv6Rib(s.v6AttrTable)
	p2v6 := routing_table.NewIPv6Rib(s.v6AttrTable)

	p1v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), PathID: 1, Attributes: attrA})
	p2v4.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("198.51.100.0/24"), PathID: 1, Attributes: attrB})
	p1v6.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("2001:db8:1::/48"), PathID: 1, Attributes: attrA})
	p2v6.Insert(routing_table.Route{Prefix: netip.MustParsePrefix("2001:db8:2::/48"), PathID: 1, Attributes: attrB})

	p1 := &peer{ip: "192.0.2.1", v4rib: p1v4, v6rib: p1v6}
	p2 := &peer{ip: "192.0.2.2", v4rib: p2v4, v6rib: p2v6}
	p1.status.Store(uint32(StatusEstablished))
	p2.status.Store(uint32(StatusEstablished))
	s.peers = []*peer{p1, p2}

	v4Mem := p1v4.MemoryUsage()
	v6Mem := p1v6.MemoryUsage()
	p2v4Mem := p2v4.MemoryUsage()
	p2v6Mem := p2v6.MemoryUsage()

	stats := s.collectStats()

	wantP1 := v4Mem.RoutingTablesEffective + v4Mem.RoutingTablesOverhead + v6Mem.RoutingTablesEffective + v6Mem.RoutingTablesOverhead
	wantP2 := p2v4Mem.RoutingTablesEffective + p2v4Mem.RoutingTablesOverhead + p2v6Mem.RoutingTablesEffective + p2v6Mem.RoutingTablesOverhead
	if got := stats.PeerStats[s.getPeerName(p1)].RibRamBytes; got != wantP1 {
		t.Errorf("p1 RibRamBytes = %d, want %d (trie RAM only)", got, wantP1)
	}
	if got := stats.PeerStats[s.getPeerName(p2)].RibRamBytes; got != wantP2 {
		t.Errorf("p2 RibRamBytes = %d, want %d (trie RAM only)", got, wantP2)
	}

	wantTotal := wantP1 + wantP2 +
		v4Mem.RouteAttributesEffective + v4Mem.RouteAttributesOverhead +
		v6Mem.RouteAttributesEffective + v6Mem.RouteAttributesOverhead
	if stats.TotalPeerRibRamBytes != wantTotal {
		t.Errorf("TotalPeerRibRamBytes = %d, want %d (shared attr RAM counted once)", stats.TotalPeerRibRamBytes, wantTotal)
	}

	// With 0 peers attached to s, AttrDedupStats.StoredBytes should still come directly from AttrTable.
	s.peers = nil
	zeroPeerStats := s.collectStats()
	if got := zeroPeerStats.GetIpv4AttrDedup().GetStoredBytes(); got != v4Mem.RouteAttributesEffective {
		t.Errorf("0-peer Ipv4AttrDedup.StoredBytes = %d, want %d", got, v4Mem.RouteAttributesEffective)
	}
	if got := zeroPeerStats.GetIpv6AttrDedup().GetStoredBytes(); got != v6Mem.RouteAttributesEffective {
		t.Errorf("0-peer Ipv6AttrDedup.StoredBytes = %d, want %d", got, v6Mem.RouteAttributesEffective)
	}
}
