package server

import (
	"encoding/json"
	"math"
	"net/netip"
	"runtime/debug"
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

func TestExtractBuildVersions(t *testing.T) {
	t.Run("tagged release and mellowdrifter deps", func(t *testing.T) {
		bi := &debug.BuildInfo{
			Main: debug.Module{Path: "github.com/mellowdrifter/bgpwatch", Version: "v1.6.1"},
			Deps: []*debug.Module{
				{Path: "github.com/mellowdrifter/routing_table", Version: "v1.6.1"},
				{Path: "github.com/mellowdrifter/bogons", Version: "v1.4.1"},
				{
					Path:    "github.com/mellowdrifter/other",
					Version: "v0.1.0",
					Replace: &debug.Module{Path: "github.com/mellowdrifter/other", Version: "v0.2.0"},
				},
				{Path: "google.golang.org/grpc", Version: "v1.84.0"},
			},
		}

		ver, mods := extractBuildVersions(bi, "")
		if ver != "v1.6.1" {
			t.Fatalf("version = %q, want %q", ver, "v1.6.1")
		}
		want := map[string]string{
			"bgpwatch":      "v1.6.1",
			"routing_table": "v1.6.1",
			"bogons":        "v1.4.1",
			"other":         "v0.2.0",
		}
		if len(mods) != len(want) {
			t.Fatalf("mods len = %d (%v), want %d (%v)", len(mods), mods, len(want), want)
		}
		for k, w := range want {
			if got := mods[k]; got != w {
				t.Errorf("mods[%q] = %q, want %q", k, got, w)
			}
		}
	})

	t.Run("devel falls back to short vcs revision with dirty suffix", func(t *testing.T) {
		bi := &debug.BuildInfo{
			Main: debug.Module{Path: "github.com/mellowdrifter/bgpwatch", Version: "(devel)"},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "abcdef1234567890"},
				{Key: "vcs.modified", Value: "true"},
			},
		}

		ver, mods := extractBuildVersions(bi, "")
		if ver != "abcdef1-dirty" {
			t.Fatalf("version = %q, want %q", ver, "abcdef1-dirty")
		}
		if mods["bgpwatch"] != "abcdef1-dirty" {
			t.Errorf("mods[bgpwatch] = %q, want %q", mods["bgpwatch"], "abcdef1-dirty")
		}
	})

	t.Run("explicit override wins", func(t *testing.T) {
		bi := &debug.BuildInfo{
			Main: debug.Module{Path: "github.com/mellowdrifter/bgpwatch", Version: "v1.6.1"},
		}
		ver, mods := extractBuildVersions(bi, "v1.6.1-custom")
		if ver != "v1.6.1-custom" || mods["bgpwatch"] != "v1.6.1-custom" {
			t.Fatalf("got (%q, %v), want v1.6.1-custom", ver, mods)
		}
	})
}

func TestCollectStatsPopulatesVersions(t *testing.T) {
	s := New(Config{})
	stats := s.collectStats()
	if stats.GetVersion() == "" {
		t.Fatalf("expected non-empty Version")
	}
	mods := stats.GetModuleVersions()
	orig := mods["bgpwatch"]
	if orig == "" {
		t.Fatalf("expected non-empty ModuleVersions[bgpwatch], got %v", mods)
	}
	if orig != stats.GetVersion() {
		t.Errorf("ModuleVersions[bgpwatch] = %q, want %q", orig, stats.GetVersion())
	}

	// Mutating returned map must not affect future collectStats() calls.
	mods["bgpwatch"] = "mutated"
	mods["injected"] = "bad"

	stats2 := s.collectStats()
	if got := stats2.GetModuleVersions()["bgpwatch"]; got != orig {
		t.Errorf("second call ModuleVersions[bgpwatch] = %q, want %q", got, orig)
	}
	if _, exists := stats2.GetModuleVersions()["injected"]; exists {
		t.Errorf("mutation leaked into subsequent collectStats() call")
	}
}
