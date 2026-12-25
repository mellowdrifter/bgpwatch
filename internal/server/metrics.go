package server

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type metricsServer struct {
	httpServer *http.Server
	listener   net.Listener
}

func (ms *metricsServer) shutdown(ctx context.Context) error {
	if ms == nil || ms.httpServer == nil {
		return nil
	}
	return ms.httpServer.Shutdown(ctx)
}

func newMetricsRegistry(s *Server) *prometheus.Registry {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	ver, commit, goVer := BuildInfo()
	buildInfo := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "build_info",
		Help: "A metric with a constant '1' value labeled by version, commit, and go_version.",
		ConstLabels: prometheus.Labels{
			"service":    "bgpwatch",
			"version":    ver,
			"commit":     commit,
			"go_version": goVer,
		},
	})
	buildInfo.Set(1)
	reg.MustRegister(buildInfo)

	if s != nil {
		reg.MustRegister(newBgpwatchCollector(s))
	}
	return reg
}

func newMetricsServer(addr string, s *Server) (*metricsServer, error) {
	reg := newMetricsRegistry(s)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}

	httpSrv := &http.Server{
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	ms := &metricsServer{httpServer: httpSrv, listener: ln}
	go func() {
		if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("metrics server error: %v\n", err)
		}
	}()
	return ms, nil
}

func (s *Server) startMetricsServer() {
	addr := strings.TrimSpace(s.Conf.MetricsAddr)
	if addr == "" || strings.EqualFold(addr, "off") {
		return
	}
	ms, err := newMetricsServer(addr, s)
	if err != nil {
		log.Printf("WARNING: metrics server disabled (%s): %v\n", addr, err)
		return
	}
	s.mutex.Lock()
	s.metricsSrv = ms
	s.mutex.Unlock()
	log.Printf("Metrics server listening on %s\n", ms.listener.Addr().String())
}

type bgpwatchCollector struct {
	srv                *Server
	peersEstablished   *prometheus.Desc
	peerUp             *prometheus.Desc
	peerPrefixes       *prometheus.Desc
	peerPaths          *prometheus.Desc
	peerRibBytes       *prometheus.Desc
	peerFlaps          *prometheus.Desc
	attrTableUnique    *prometheus.Desc
	attrTableBytes     *prometheus.Desc
	attrTableDedup     *prometheus.Desc
}

func newBgpwatchCollector(srv *Server) *bgpwatchCollector {
	return &bgpwatchCollector{
		srv: srv,
		peersEstablished: prometheus.NewDesc(
			"bgpwatch_peers_established",
			"Total number of BGP peers currently in Established state.",
			nil, nil,
		),
		peerUp: prometheus.NewDesc(
			"bgpwatch_peer_up",
			"Whether the BGP peer session is Established (1 = up, 0 = down).",
			[]string{"peer"}, nil,
		),
		peerPrefixes: prometheus.NewDesc(
			"bgpwatch_peer_prefixes",
			"Total number of unique prefixes (IPv4 + IPv6) stored for this peer.",
			[]string{"peer"}, nil,
		),
		peerPaths: prometheus.NewDesc(
			"bgpwatch_peer_paths",
			"Total number of paths (IPv4 + IPv6, including Add-Path) stored for this peer.",
			[]string{"peer"}, nil,
		),
		peerRibBytes: prometheus.NewDesc(
			"bgpwatch_peer_rib_bytes",
			"Estimated RIB memory usage in bytes for this peer.",
			[]string{"peer"}, nil,
		),
		peerFlaps: prometheus.NewDesc(
			"bgpwatch_peer_flaps_total",
			"Total number of session flaps recorded for this peer.",
			[]string{"peer"}, nil,
		),
		attrTableUnique: prometheus.NewDesc(
			"bgpwatch_attr_table_unique",
			"Number of unique deduplicated route attribute entries per address family.",
			[]string{"family"}, nil,
		),
		attrTableBytes: prometheus.NewDesc(
			"bgpwatch_attr_table_bytes",
			"Stored bytes in the shared route attribute table per address family.",
			[]string{"family"}, nil,
		),
		attrTableDedup: prometheus.NewDesc(
			"bgpwatch_attr_table_dedup_ratio",
			"Deduplication ratio (total_paths / unique_attributes) per address family.",
			[]string{"family"}, nil,
		),
	}
}

func (c *bgpwatchCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.peersEstablished
	ch <- c.peerUp
	ch <- c.peerPrefixes
	ch <- c.peerPaths
	ch <- c.peerRibBytes
	ch <- c.peerFlaps
	ch <- c.attrTableUnique
	ch <- c.attrTableBytes
	ch <- c.attrTableDedup
}

func configuredPeerLabel(ip string, cfg PeerConfig, nameCount map[string]int) string {
	name := cfg.Name
	if name == "" {
		name = anonymizePeer(ip)
	}
	if nameCount[name] > 1 {
		if addr, err := netip.ParseAddr(ip); err == nil {
			if addr.Is4() {
				return name + "-v4"
			}
			if addr.Is6() {
				return name + "-v6"
			}
		}
	}
	return name
}

func (c *bgpwatchCollector) Collect(ch chan<- prometheus.Metric) {
	c.srv.mutex.RLock()
	activeIPs := make(map[string]struct{}, len(c.srv.peers))
	for _, p := range c.srv.peers {
		activeIPs[p.ip] = struct{}{}
	}
	flapsByIP := make(map[string]uint32, len(c.srv.peerStats))
	for ip, ps := range c.srv.peerStats {
		if ps != nil {
			flapsByIP[ip] = ps.flaps
		}
	}
	c.srv.mutex.RUnlock()

	stats := c.srv.collectStats()
	if stats == nil {
		return
	}

	var est float64
	emitted := make(map[string]struct{}, len(stats.PeerStats)+len(c.srv.Conf.PeersConfig))
	for name, ps := range stats.PeerStats {
		var up float64
		if ps.State == StatusEstablished.String() {
			up = 1
			est++
		}
		emitted[name] = struct{}{}
		ch <- prometheus.MustNewConstMetric(c.peerUp, prometheus.GaugeValue, up, name)
		ch <- prometheus.MustNewConstMetric(c.peerPrefixes, prometheus.GaugeValue, float64(ps.PrefixCount), name)
		ch <- prometheus.MustNewConstMetric(c.peerPaths, prometheus.GaugeValue, float64(ps.PathCount), name)
		ch <- prometheus.MustNewConstMetric(c.peerRibBytes, prometheus.GaugeValue, float64(ps.RibRamBytes), name)
		ch <- prometheus.MustNewConstMetric(c.peerFlaps, prometheus.CounterValue, float64(ps.Flaps), name)
	}

	if len(c.srv.Conf.PeersConfig) > 0 {
		nameCount := make(map[string]int, len(c.srv.Conf.PeersConfig))
		for ip, cfg := range c.srv.Conf.PeersConfig {
			base := cfg.Name
			if base == "" {
				base = anonymizePeer(ip)
			}
			nameCount[base]++
		}
		for ip, cfg := range c.srv.Conf.PeersConfig {
			if _, ok := activeIPs[ip]; ok {
				continue
			}
			label := configuredPeerLabel(ip, cfg, nameCount)
			if _, dup := emitted[label]; dup {
				continue
			}
			emitted[label] = struct{}{}
			ch <- prometheus.MustNewConstMetric(c.peerUp, prometheus.GaugeValue, 0, label)
			ch <- prometheus.MustNewConstMetric(c.peerPrefixes, prometheus.GaugeValue, 0, label)
			ch <- prometheus.MustNewConstMetric(c.peerPaths, prometheus.GaugeValue, 0, label)
			ch <- prometheus.MustNewConstMetric(c.peerRibBytes, prometheus.GaugeValue, 0, label)
			ch <- prometheus.MustNewConstMetric(c.peerFlaps, prometheus.CounterValue, float64(flapsByIP[ip]), label)
		}
	}

	ch <- prometheus.MustNewConstMetric(c.peersEstablished, prometheus.GaugeValue, est)

	if v4 := stats.Ipv4AttrDedup; v4 != nil {
		ch <- prometheus.MustNewConstMetric(c.attrTableUnique, prometheus.GaugeValue, float64(v4.UniqueAttributes), "ipv4")
		ch <- prometheus.MustNewConstMetric(c.attrTableBytes, prometheus.GaugeValue, float64(v4.StoredBytes), "ipv4")
		ch <- prometheus.MustNewConstMetric(c.attrTableDedup, prometheus.GaugeValue, v4.DedupRatio, "ipv4")
	}
	if v6 := stats.Ipv6AttrDedup; v6 != nil {
		ch <- prometheus.MustNewConstMetric(c.attrTableUnique, prometheus.GaugeValue, float64(v6.UniqueAttributes), "ipv6")
		ch <- prometheus.MustNewConstMetric(c.attrTableBytes, prometheus.GaugeValue, float64(v6.StoredBytes), "ipv6")
		ch <- prometheus.MustNewConstMetric(c.attrTableDedup, prometheus.GaugeValue, v6.DedupRatio, "ipv6")
	}
}
