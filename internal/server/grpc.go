package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unsafe"

	pb "github.com/mellowdrifter/bgpwatch/proto"
	"github.com/mellowdrifter/bogons"
	"github.com/mellowdrifter/routing_table"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"
)

type grpcServer struct {
	pb.UnimplementedBGPWatchServer
	bgp *Server
}

func (g *grpcServer) GetTotals(ctx context.Context, in *pb.Empty) (*pb.TotalsResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	peers := g.snapshotPeers()

	var totalV4Paths, totalV6Paths int64
	for _, p := range peers {
		if p.v4rib != nil {
			totalV4Paths += int64(p.v4rib.PathCount())
		}
		if p.v6rib != nil {
			totalV6Paths += int64(p.v6rib.PathCount())
		}
	}

	g.bgp.globalMasksMu.RLock()
	ipv4Count := int32(len(g.bgp.v4PrefixRefs))
	ipv6Count := int32(len(g.bgp.v6PrefixRefs))
	g.bgp.globalMasksMu.RUnlock()

	return &pb.TotalsResponse{
		Ipv4Count:      ipv4Count,
		Ipv6Count:      ipv6Count,
		TotalIpv4Paths: totalV4Paths,
		TotalIpv6Paths: totalV6Paths,
	}, nil
}

func (g *grpcServer) GetMasks(ctx context.Context, in *pb.Empty) (*pb.MasksResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	v4masks := make(map[int32]int32)
	v6masks := make(map[int32]int32)

	g.bgp.globalMasksMu.RLock()
	for k, v := range g.bgp.v4Masks {
		v4masks[k] = v
	}
	for k, v := range g.bgp.v6Masks {
		v6masks[k] = v
	}
	g.bgp.globalMasksMu.RUnlock()

	return &pb.MasksResponse{
		Ipv4Masks: v4masks,
		Ipv6Masks: v6masks,
	}, nil
}

func (g *grpcServer) snapshotPeers() []*peer {
	g.bgp.mutex.RLock()
	defer g.bgp.mutex.RUnlock()
	out := make([]*peer, len(g.bgp.peers))
	copy(out, g.bgp.peers)
	return out
}

func (g *grpcServer) checkReady() error {
	peers := g.snapshotPeers()
	for _, p := range peers {
		p.mutex.RLock()
		wantEor := p.weor
		gotEor := p.v4eor || p.v6eor
		peerIP := p.ip
		p.mutex.RUnlock()

		if wantEor && !gotEor {
			return status.Errorf(codes.Unavailable, "daemon is busy synchronizing routing tables (waiting for EoR from %s)", anonymizePeer(peerIP))
		}
	}
	return nil
}

func (g *grpcServer) GetSystemStats(ctx context.Context, in *pb.Empty) (*pb.SystemStatsResponse, error) {
	return g.bgp.collectStats(), nil
}

func buildAttrDedupStats(totalPaths, uniqueAttrs, storedBytes uint64) *pb.AttrDedupStats {
	stats := &pb.AttrDedupStats{
		TotalPaths:       totalPaths,
		UniqueAttributes: uniqueAttrs,
		StoredBytes:      storedBytes,
	}
	if totalPaths > 0 && uniqueAttrs > 0 {
		ratio := float64(totalPaths) / float64(uniqueAttrs)
		savings := (1.0 - float64(uniqueAttrs)/float64(totalPaths)) * 100.0
		if savings < 0 {
			savings = 0
		}
		stats.DedupRatio = ratio
		stats.SavingsPercent = savings
		stats.EstimatedUnsharedBytes = uint64(float64(storedBytes) * ratio)
	}
	return stats
}

func attrTableMemBytes(at *routing_table.AttrTable) (unique, effective, overhead uint64) {
	if at == nil {
		return 0, 0, 0
	}
	count, sliceBytes := at.GetStats()
	effective = count*uint64(unsafe.Sizeof(routing_table.RouteAttributes{})) + sliceBytes
	overhead = count * 48
	return count, effective, overhead
}

func (s *Server) collectStats() *pb.SystemStatsResponse {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s.mutex.RLock()
	peers := make([]*peer, len(s.peers))
	copy(peers, s.peers)
	peerStatsSnap := make(map[string]persistentPeerStats, len(s.peerStats))
	for ip, ps := range s.peerStats {
		if ps != nil {
			peerStatsSnap[ip] = *ps
		}
	}
	s.mutex.RUnlock()

	var totalPeerRam uint64
	var totalV4Paths, totalV6Paths uint64
	peerStats := make(map[string]*pb.PeerStats)
	for _, p := range peers {
		p.mutex.RLock()
		v4rib, v6rib := p.v4rib, p.v6rib
		var duration uint64
		if !p.establishedTime.IsZero() {
			duration = uint64(time.Since(p.establishedTime).Seconds())
		}
		peerName := s.getPeerName(p)
		statusVal := PeerStatus(p.status.Load())
		stats := &pb.PeerStats{
			EstablishedDurationSeconds: duration,
			TotalAdvertisements:        p.updates,
			TotalWithdrawals:           p.withdraws,
			AddPath:                    len(p.param.AddPath) > 0,
			GracefulRestart:            p.param.GracefulRestart,
			Ipv4Eor:                    p.v4eor,
			Ipv6Eor:                    p.v6eor,
			Name:                       peerName,
			GrActive:                   statusVal != StatusEstablished,
			MsgRecv:                    p.msgRecv,
			InUpdates:                  p.inUpdates,
			State:                      statusVal.String(),
		}
		peerIP := p.ip
		p.mutex.RUnlock()

		var peerRam uint64
		var attrCount, pfxCount, pathCount uint64
		if v4rib != nil {
			pmem := v4rib.MemoryUsage()
			peerRam += pmem.RoutingTablesEffective + pmem.RoutingTablesOverhead
			attrCount += uint64(v4rib.AttributeCount())
			pfxCount += uint64(v4rib.Count())
			v4Paths := uint64(v4rib.PathCount())
			pathCount += v4Paths
			totalV4Paths += v4Paths
		}
		if v6rib != nil {
			pmem := v6rib.MemoryUsage()
			peerRam += pmem.RoutingTablesEffective + pmem.RoutingTablesOverhead
			attrCount += uint64(v6rib.AttributeCount())
			pfxCount += uint64(v6rib.Count())
			v6Paths := uint64(v6rib.PathCount())
			pathCount += v6Paths
			totalV6Paths += v6Paths
		}

		totalPeerRam += peerRam
		stats.RibRamBytes = peerRam
		stats.UniqueAttributes = attrCount
		stats.PrefixCount = pfxCount
		stats.PathCount = pathCount

		// Read persistent stats from snapshot taken under s.mutex (avoids p.mutex -> s.mutex deadlock).
		if ps, ok := peerStatsSnap[peerIP]; ok {
			stats.Flaps = ps.flaps
			stats.LastNotification = ps.lastNotification
		}

		peerStats[peerName] = stats
	}

	ps := s.sampler.Get()

	v4Unique, v4AttrEff, v4AttrOvh := attrTableMemBytes(s.v4AttrTable)
	v6Unique, v6AttrEff, v6AttrOvh := attrTableMemBytes(s.v6AttrTable)
	totalPeerRam += v4AttrEff + v4AttrOvh + v6AttrEff + v6AttrOvh

	ver, mods := runningBuildVersions()

	return &pb.SystemStatsResponse{
		TotalAppRamBytes:     m.Sys,
		HeapAllocBytes:       m.HeapAlloc,
		HeapSysBytes:         m.HeapSys,
		HeapIdleBytes:        m.HeapIdle,
		HeapReleasedBytes:    m.HeapReleased,
		NumGc:                m.NumGC,
		HeapObjects:          m.HeapObjects,
		TotalPeerRibRamBytes: totalPeerRam,
		PeerStats:            peerStats,
		PssBytes:             uint64(ps.PSSBytes),
		RssBytes:             uint64(ps.RSSBytes),
		Ipv4AttrDedup:        buildAttrDedupStats(totalV4Paths, v4Unique, v4AttrEff),
		Ipv6AttrDedup:        buildAttrDedupStats(totalV6Paths, v6Unique, v6AttrEff),
		Version:              ver,
		ModuleVersions:       mods,
	}
}

// GetRoute looks up a route by IP address (LPM) or CIDR prefix (exact match).
func (g *grpcServer) GetRoute(ctx context.Context, in *pb.RouteRequest) (*pb.RouteLookupResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	addr := strings.TrimSpace(in.GetAddress())
	if addr == "" {
		return nil, status.Error(codes.InvalidArgument, "address is required")
	}

	peers := g.snapshotPeers()
	var candidates []routing_table.Route
	var peerIPs []string
	var staleTimes []time.Time

	for _, p := range peers {
		r, err := g.performLookup(p, addr)
		if err != nil {
			continue
		}
		if r != nil {
			candidates = append(candidates, *r)
			peerIPs = append(peerIPs, anonymizePeer(p.ip))
			p.mutex.RLock()
			staleTimes = append(staleTimes, p.staleSince)
			p.mutex.RUnlock()
		}
	}

	if len(candidates) == 0 {
		return &pb.RouteLookupResponse{Found: false}, nil
	}

	// Pick best candidate
	bestIdx := 0
	for i := 1; i < len(candidates); i++ {
		if g.isBetter(candidates[i], candidates[bestIdx]) {
			bestIdx = i
		}
	}

	return &pb.RouteLookupResponse{
		Found: true,
		Route: formatRouteResponse(&candidates[bestIdx], peerIPs[bestIdx], staleTimes[bestIdx]),
	}, nil
}

func formatRouteResponse(r *routing_table.Route, peerIP string, staleSince time.Time) *pb.Route {
	if r == nil {
		return nil
	}
	var staleSeconds uint64
	if r.Stale && !staleSince.IsZero() {
		staleSeconds = uint64(time.Since(staleSince).Seconds())
	}
	return &pb.Route{
		Prefix:           r.Prefix.String(),
		PeerIp:           peerIP,
		AsPath:           r.Attributes.AsPath,
		LocalPref:        r.Attributes.LocalPref,
		Communities:      formatRouteCommunities(r.Attributes.Communities),
		LargeCommunities: formatRouteLargeCommunities(r.Attributes.LargeCommunities),
		PathId:           r.PathID,
		StaleSeconds:     staleSeconds,
	}
}

// GetRoutes looks up a route across all peers.
func (g *grpcServer) GetRoutes(ctx context.Context, in *pb.RouteRequest) (*pb.RoutesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	addr := strings.TrimSpace(in.GetAddress())
	if addr == "" {
		return nil, status.Error(codes.InvalidArgument, "address is required")
	}

	peers := g.snapshotPeers()

	var results []*pb.Route
	for _, p := range peers {
		routes, err := g.performMultiLookup(p, addr)
		if err != nil {
			continue
		}

		p.mutex.RLock()
		stSince := p.staleSince
		p.mutex.RUnlock()

		for _, r := range routes {
			results = append(results, formatRouteResponse(&r, anonymizePeer(p.ip), stSince))
		}
	}

	return &pb.RoutesResponse{Routes: results}, nil
}

func (g *grpcServer) performLookup(p *peer, addr string) (*routing_table.Route, error) {
	if strings.Contains(addr, "/") {
		prefix, err := netip.ParsePrefix(addr)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid prefix %q: %v", addr, err)
		}
		prefix = prefix.Masked()

		ip := prefix.Addr()
		if !bogons.ValidPublicPrefix(prefix) {
			return nil, status.Errorf(codes.InvalidArgument, "%s is a bogon prefix", addr)
		}

		if ip.Is4() && p.v4rib != nil {
			return p.v4rib.Lookup(prefix), nil
		}
		if ip.Is6() && p.v6rib != nil {
			return p.v6rib.Lookup(prefix), nil
		}
		return nil, nil
	}

	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid address %q: %v", addr, err)
	}

	if !bogons.ValidPublicAddr(ip) {
		return nil, status.Errorf(codes.InvalidArgument, "%s is a bogon address", addr)
	}

	if ip.Is4() && p.v4rib != nil {
		return p.v4rib.Search(ip), nil
	}
	if ip.Is6() && p.v6rib != nil {
		return p.v6rib.Search(ip), nil
	}
	return nil, nil
}

func (g *grpcServer) performMultiLookup(p *peer, addr string) ([]routing_table.Route, error) {
	if strings.Contains(addr, "/") {
		prefix, err := netip.ParsePrefix(addr)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid prefix %q: %v", addr, err)
		}
		prefix = prefix.Masked()

		ip := prefix.Addr()
		if !bogons.ValidPublicPrefix(prefix) {
			return nil, status.Errorf(codes.InvalidArgument, "%s is a bogon prefix", addr)
		}

		if ip.Is4() && p.v4rib != nil {
			return p.v4rib.AllPaths(prefix), nil
		}
		if ip.Is6() && p.v6rib != nil {
			return p.v6rib.AllPaths(prefix), nil
		}
		return nil, nil
	}

	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid address %q: %v", addr, err)
	}

	if !bogons.ValidPublicAddr(ip) {
		return nil, status.Errorf(codes.InvalidArgument, "%s is a bogon address", addr)
	}

	if ip.Is4() && p.v4rib != nil {
		return p.v4rib.AllPathsSearch(ip), nil
	}
	if ip.Is6() && p.v6rib != nil {
		return p.v6rib.AllPathsSearch(ip), nil
	}
	return nil, nil
}

func formatRouteCommunities(communities []uint32) []*pb.Community {
	if len(communities) == 0 {
		return nil
	}
	result := make([]*pb.Community, len(communities))
	for i, c := range communities {
		result[i] = &pb.Community{
			High: c >> 16,
			Low:  c & 0xFFFF,
		}
	}
	return result
}

func formatRouteLargeCommunities(lc []routing_table.LargeCommunity) []*pb.LargeCommunity {
	if len(lc) == 0 {
		return nil
	}
	result := make([]*pb.LargeCommunity, len(lc))
	for i, c := range lc {
		result[i] = &pb.LargeCommunity{
			GlobalAdmin: c.GlobalAdmin,
			LocalData1:  c.LocalData1,
			LocalData2:  c.LocalData2,
		}
	}
	return result
}

func (g *grpcServer) GetPrefixesByOrigin(ctx context.Context, in *pb.OriginRequest) (*pb.PrefixesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	asn := in.GetAsn()
	if asn == 0 {
		return nil, status.Error(codes.InvalidArgument, "ASN is required")
	}

	if !bogons.ValidPublicASN(asn) {
		return nil, status.Errorf(codes.InvalidArgument, "AS%d is not a valid public ASN", asn)
	}

	peers := g.snapshotPeers()
	seen := make(map[netip.Prefix]struct{})
	var results []*pb.Prefix

	for _, p := range peers {
		var v4, v6 []routing_table.Route
		if p.v4rib != nil {
			v4 = p.v4rib.PrefixesByOriginASN(asn)
		}
		if p.v6rib != nil {
			v6 = p.v6rib.PrefixesByOriginASN(asn)
		}
		for _, r := range v4 {
			if _, ok := seen[r.Prefix]; !ok {
				seen[r.Prefix] = struct{}{}
				results = append(results, &pb.Prefix{Prefix: r.Prefix.String()})
			}
		}
		for _, r := range v6 {
			if _, ok := seen[r.Prefix]; !ok {
				seen[r.Prefix] = struct{}{}
				results = append(results, &pb.Prefix{Prefix: r.Prefix.String()})
			}
		}
	}

	return &pb.PrefixesResponse{
		Prefixes: results,
	}, nil
}

func (g *grpcServer) GetRoutesByOrigin(ctx context.Context, in *pb.OriginRequest) (*pb.RoutesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	asn := in.GetAsn()
	if asn == 0 {
		return nil, status.Error(codes.InvalidArgument, "ASN is required")
	}

	if !bogons.ValidPublicASN(asn) {
		return nil, status.Errorf(codes.InvalidArgument, "AS%d is not a valid public ASN", asn)
	}

	peers := g.snapshotPeers()
	type candidate struct {
		route      routing_table.Route
		peerIP     string
		staleSince time.Time
	}
	prefixToBest := make(map[netip.Prefix]candidate)

	for _, p := range peers {
		var all []routing_table.Route
		if p.v4rib != nil {
			all = p.v4rib.PrefixesByOriginASN(asn)
		}
		if p.v6rib != nil {
			all = append(all, p.v6rib.PrefixesByOriginASN(asn)...)
		}
		p.mutex.RLock()
		stSince := p.staleSince
		p.mutex.RUnlock()
		for _, r := range all {
			existing, ok := prefixToBest[r.Prefix]
			if !ok || g.isBetter(r, existing.route) {
				prefixToBest[r.Prefix] = candidate{route: r, peerIP: anonymizePeer(p.ip), staleSince: stSince}
			}
		}
	}

	results := make([]*pb.Route, 0, len(prefixToBest))
	for _, c := range prefixToBest {
		results = append(results, formatRouteResponse(&c.route, c.peerIP, c.staleSince))
	}

	return &pb.RoutesResponse{
		Routes: results,
	}, nil
}

func (g *grpcServer) GetPrefixesByAsPath(ctx context.Context, in *pb.AsPathRequest) (*pb.RoutesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	regexStr := in.GetRegex()
	if regexStr == "" {
		return nil, status.Error(codes.InvalidArgument, "regex is required")
	}

	goRegex := ciscoRegexpToGo(regexStr)
	re, err := regexp.Compile(goRegex)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid regex %q: %v", regexStr, err)
	}

	peers := g.snapshotPeers()
	type candidate struct {
		route      routing_table.Route
		peerIP     string
		staleSince time.Time
	}
	prefixToBest := make(map[netip.Prefix]candidate)

	for _, p := range peers {
		var all []routing_table.Route
		if p.v4rib != nil {
			all = p.v4rib.PrefixesByAsPathRegex(re)
		}
		if p.v6rib != nil {
			all = append(all, p.v6rib.PrefixesByAsPathRegex(re)...)
		}
		p.mutex.RLock()
		stSince := p.staleSince
		p.mutex.RUnlock()
		for _, r := range all {
			existing, ok := prefixToBest[r.Prefix]
			if !ok || g.isBetter(r, existing.route) {
				prefixToBest[r.Prefix] = candidate{route: r, peerIP: anonymizePeer(p.ip), staleSince: stSince}
			}
		}
	}

	results := make([]*pb.Route, 0, len(prefixToBest))
	for _, c := range prefixToBest {
		results = append(results, formatRouteResponse(&c.route, c.peerIP, c.staleSince))
	}

	return &pb.RoutesResponse{
		Routes: results,
	}, nil
}
func (g *grpcServer) GetPrefixesByCommunity(ctx context.Context, in *pb.CommunityRequest) (*pb.RoutesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	comm := in.GetCommunity()
	if comm == 0 {
		return nil, status.Error(codes.InvalidArgument, "community is required")
	}

	peers := g.snapshotPeers()
	type candidate struct {
		route      routing_table.Route
		peerIP     string
		staleSince time.Time
	}
	prefixToBest := make(map[netip.Prefix]candidate)

	for _, p := range peers {
		var all []routing_table.Route
		if p.v4rib != nil {
			all = p.v4rib.PrefixesByCommunity(comm)
		}
		if p.v6rib != nil {
			all = append(all, p.v6rib.PrefixesByCommunity(comm)...)
		}
		p.mutex.RLock()
		stSince := p.staleSince
		p.mutex.RUnlock()
		for _, r := range all {
			existing, ok := prefixToBest[r.Prefix]
			if !ok || g.isBetter(r, existing.route) {
				prefixToBest[r.Prefix] = candidate{route: r, peerIP: anonymizePeer(p.ip), staleSince: stSince}
			}
		}
	}

	results := make([]*pb.Route, 0, len(prefixToBest))
	for _, c := range prefixToBest {
		results = append(results, formatRouteResponse(&c.route, c.peerIP, c.staleSince))
	}

	return &pb.RoutesResponse{
		Routes: results,
	}, nil
}

func (g *grpcServer) GetPrefixesByLargeCommunity(ctx context.Context, in *pb.LargeCommunityRequest) (*pb.RoutesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	pbLc := in.GetCommunity()
	if pbLc == nil {
		return nil, status.Error(codes.InvalidArgument, "large community is required")
	}
	lc := routing_table.LargeCommunity{
		GlobalAdmin: pbLc.GlobalAdmin,
		LocalData1:  pbLc.LocalData1,
		LocalData2:  pbLc.LocalData2,
	}

	peers := g.snapshotPeers()
	type candidate struct {
		route      routing_table.Route
		peerIP     string
		staleSince time.Time
	}
	prefixToBest := make(map[netip.Prefix]candidate)

	for _, p := range peers {
		var all []routing_table.Route
		if p.v4rib != nil {
			all = p.v4rib.PrefixesByLargeCommunity(lc)
		}
		if p.v6rib != nil {
			all = append(all, p.v6rib.PrefixesByLargeCommunity(lc)...)
		}
		p.mutex.RLock()
		stSince := p.staleSince
		p.mutex.RUnlock()
		for _, r := range all {
			existing, ok := prefixToBest[r.Prefix]
			if !ok || g.isBetter(r, existing.route) {
				prefixToBest[r.Prefix] = candidate{route: r, peerIP: anonymizePeer(p.ip), staleSince: stSince}
			}
		}
	}

	results := make([]*pb.Route, 0, len(prefixToBest))
	for _, c := range prefixToBest {
		results = append(results, formatRouteResponse(&c.route, c.peerIP, c.staleSince))
	}

	return &pb.RoutesResponse{
		Routes: results,
	}, nil
}

// GetInvalidPrefixes returns all IPv4 and IPv6 prefixes with local_pref = 50 (lightweight).
// If in.GetAsn() > 0, it filters by origin ASN; if in.GetAsn() == 0, it returns all invalid prefixes.
func (g *grpcServer) GetInvalidPrefixes(ctx context.Context, in *pb.OriginRequest) (*pb.PrefixesResponse, error) {
	if err := g.checkReady(); err != nil {
		return nil, err
	}

	var asn uint32
	if in != nil {
		asn = in.GetAsn()
	}

	if asn > 0 && !bogons.ValidPublicASN(asn) {
		return nil, status.Errorf(codes.InvalidArgument, "AS%d is not a valid public ASN", asn)
	}

	peers := g.snapshotPeers()
	seen := make(map[netip.Prefix]struct{})
	results := make([]*pb.Prefix, 0)

	if asn > 0 {
		for _, p := range peers {
			if p.v4rib != nil {
				for _, r := range p.v4rib.PrefixesByOriginASN(asn) {
					if r.Attributes != nil && r.Attributes.LocalPref == 50 {
						if _, ok := seen[r.Prefix]; !ok {
							seen[r.Prefix] = struct{}{}
							results = append(results, &pb.Prefix{Prefix: r.Prefix.String()})
						}
					}
				}
			}
			if p.v6rib != nil {
				for _, r := range p.v6rib.PrefixesByOriginASN(asn) {
					if r.Attributes != nil && r.Attributes.LocalPref == 50 {
						if _, ok := seen[r.Prefix]; !ok {
							seen[r.Prefix] = struct{}{}
							results = append(results, &pb.Prefix{Prefix: r.Prefix.String()})
						}
					}
				}
			}
		}
		return &pb.PrefixesResponse{Prefixes: results}, nil
	}

	for _, p := range peers {
		p.mutex.RLock()
		hasAddPath := len(p.param.AddPath) > 0
		p.mutex.RUnlock()

		if p.v4rib != nil {
			for _, pfx := range p.v4rib.AllPrefixes() {
				if _, ok := seen[pfx]; ok {
					continue
				}
				if r := p.v4rib.Lookup(pfx); r != nil && r.Attributes != nil && r.Attributes.LocalPref == 50 {
					seen[pfx] = struct{}{}
					results = append(results, &pb.Prefix{Prefix: pfx.String()})
					continue
				}
				if hasAddPath {
					for _, path := range p.v4rib.AllPaths(pfx) {
						if path.Attributes != nil && path.Attributes.LocalPref == 50 {
							seen[pfx] = struct{}{}
							results = append(results, &pb.Prefix{Prefix: pfx.String()})
							break
						}
					}
				}
			}
		}

		if p.v6rib != nil {
			for _, pfx := range p.v6rib.AllPrefixes() {
				if _, ok := seen[pfx]; ok {
					continue
				}
				if r := p.v6rib.Lookup(pfx); r != nil && r.Attributes != nil && r.Attributes.LocalPref == 50 {
					seen[pfx] = struct{}{}
					results = append(results, &pb.Prefix{Prefix: pfx.String()})
					continue
				}
				if hasAddPath {
					for _, path := range p.v6rib.AllPaths(pfx) {
						if path.Attributes != nil && path.Attributes.LocalPref == 50 {
							seen[pfx] = struct{}{}
							results = append(results, &pb.Prefix{Prefix: pfx.String()})
							break
						}
					}
				}
			}
		}
	}

	return &pb.PrefixesResponse{Prefixes: results}, nil
}

func (g *grpcServer) isBetter(curr, best routing_table.Route) bool {
	lp1 := curr.Attributes.LocalPref
	if lp1 == 0 {
		lp1 = 100
	}
	lp2 := best.Attributes.LocalPref
	if lp2 == 0 {
		lp2 = 100
	}

	if lp1 > lp2 {
		return true
	}
	if lp1 < lp2 {
		return false
	}
	if len(curr.Attributes.AsPath) < len(best.Attributes.AsPath) {
		return true
	}
	if len(curr.Attributes.AsPath) > len(best.Attributes.AsPath) {
		return false
	}
	return curr.PathID < best.PathID
}

func anonymizePeer(ip string) string {
	hash := sha256.Sum256([]byte(ip))
	return "peer-" + hex.EncodeToString(hash[:4])
}

func (s *Server) getPeerName(p *peer) string {
	name := anonymizePeer(p.ip)

	// Check config for an override name
	if cfg, ok := s.Conf.PeersConfig[p.ip]; ok && cfg.Name != "" {
		name = cfg.Name
	}

	// Handle multiple sessions from the same name by appending address family if separate
	if p.v4rib != nil && p.v6rib == nil {
		return name + "-v4"
	}
	if p.v6rib != nil && p.v4rib == nil {
		return name + "-v6"
	}
	return name
}

func ciscoRegexpToGo(cisco string) string {
	return strings.ReplaceAll(cisco, "_", "(?:^| +|$)")
}

func (s *Server) startGRPC(port int) *grpc.Server {
	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		log.Fatalf("failed to listen for gRPC: %v", err)
	}

	srv := grpc.NewServer()
	pb.RegisterBGPWatchServer(srv, &grpcServer{bgp: s})
	reflection.Register(srv)

	// Add HTTP wrapper for system stats
	if s.Conf.HttpPort > 0 {
		mux := http.NewServeMux()
		mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
			stats := s.collectStats()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "*")
			json.NewEncoder(w).Encode(stats)
		})
		go func() {
			log.Printf("HTTP stats server listening on port %d\n", s.Conf.HttpPort)
			if err := http.ListenAndServe(fmt.Sprintf(":%d", s.Conf.HttpPort), mux); err != nil {
				log.Printf("HTTP server failed: %v\n", err)
			}
		}()
	}

	log.Printf("gRPC server listening on port %d\n", port)
	go func() {
		if err := srv.Serve(lis); err != nil {
			log.Printf("gRPC server failed: %v\n", err)
		}
	}()

	return srv
}
