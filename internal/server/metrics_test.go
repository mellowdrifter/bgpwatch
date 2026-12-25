package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mellowdrifter/routing_table"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestBgpwatchMetricsEndpoint(t *testing.T) {
	srv := New(Config{})
	ms, err := newMetricsServer("127.0.0.1:0", srv)
	if err != nil {
		t.Fatalf("newMetricsServer: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ms.shutdown(ctx)
	}()

	addr := ms.listener.Addr().String()
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d", resp.StatusCode)
	}

	resp, err = http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics body: %v", err)
	}
	body := string(b)

	want := []string{
		`build_info{`,
		`service="bgpwatch"`,
		`bgpwatch_peers_established 0`,
		`bgpwatch_attr_table_unique{family="ipv4"} 0`,
		`bgpwatch_attr_table_unique{family="ipv6"} 0`,
	}
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("expected /metrics output to contain %q\nbody:\n%s", s, body)
		}
	}
}

func TestCollectStatsNoABBADeadlock(t *testing.T) {
	srv := New(Config{})
	p := &peer{ip: "192.0.2.1"}
	srv.peers = []*peer{p}
	srv.peerStats[p.ip] = &persistentPeerStats{flaps: 1}

	done := make(chan struct{})
	go func() {
		defer close(done)
		errCh := make(chan struct{})
		go func() {
			for i := 0; i < 300; i++ {
				srv.mutex.Lock()
				p.mutex.Lock()
				srv.peerStats[p.ip].flaps++
				p.mutex.Unlock()
				srv.mutex.Unlock()
			}
			close(errCh)
		}()
		for i := 0; i < 300; i++ {
			_ = srv.collectStats()
		}
		<-errCh
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("deadlock detected between collectStats() and s.mutex->p.mutex lock order")
	}
}

func TestCollectStatsConcurrentRIBSwap(t *testing.T) {
	srv := New(Config{})
	p := &peer{ip: "192.0.2.2"}
	srv.peers = []*peer{p}
	v4 := routing_table.NewIPv4Rib(srv.v4AttrTable)
	v6 := routing_table.NewIPv6Rib(srv.v6AttrTable)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			p.mutex.Lock()
			if i%2 == 0 {
				p.v4rib = v4
				p.v6rib = v6
			} else {
				p.v4rib = nil
				p.v6rib = nil
			}
			p.mutex.Unlock()
		}
	}()

	for i := 0; i < 200; i++ {
		_ = srv.collectStats()
	}
	<-done
}

func TestBgpwatchMetricsEmitsDownForConfiguredAbsentPeers(t *testing.T) {
	srv := New(Config{
		PeersConfig: map[string]PeerConfig{
			"192.0.2.1":   {IP: "192.0.2.1", Name: "bgp1"},
			"2001:db8::1": {IP: "2001:db8::1", Name: "bgp1"},
			"192.0.2.3":   {IP: "192.0.2.3", Name: "bgp3"},
		},
	})
	p := &peer{ip: "192.0.2.1", v4rib: routing_table.NewIPv4Rib(srv.v4AttrTable)}
	p.status.Store(uint32(StatusEstablished))
	srv.peers = []*peer{p}
	srv.peerStats["2001:db8::1"] = &persistentPeerStats{flaps: 2}

	ms, err := newMetricsServer("127.0.0.1:0", srv)
	if err != nil {
		t.Fatalf("newMetricsServer: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = ms.shutdown(ctx)
	}()

	resp, err := http.Get("http://" + ms.listener.Addr().String() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /metrics, got %d", resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics body: %v", err)
	}
	body := string(b)

	want := []string{
		`bgpwatch_peers_established 1`,
		`bgpwatch_peer_up{peer="bgp1-v4"} 1`,
		`bgpwatch_peer_up{peer="bgp1-v6"} 0`,
		`bgpwatch_peer_flaps_total{peer="bgp1-v6"} 2`,
		`bgpwatch_peer_up{peer="bgp3"} 0`,
	}
	for _, s := range want {
		if !strings.Contains(body, s) {
			t.Errorf("expected /metrics output to contain %q\nbody:\n%s", s, body)
		}
	}
}

func TestStopDoesNotDeadlockWithMetricsScrape(t *testing.T) {
	srv := New(Config{})
	reg := newMetricsRegistry(srv)
	metricsHandler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{})

	started := make(chan struct{})
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		metricsHandler.ServeHTTP(w, r)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	httpSrv := &http.Server{Handler: mux}
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	srv.metricsSrv = &metricsServer{httpServer: httpSrv, listener: ln}

	reqErr := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/metrics")
		if err != nil {
			reqErr <- err
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		reqErr <- nil
	}()

	<-started
	stopDone := make(chan struct{})
	go func() {
		srv.Stop()
		close(stopDone)
	}()

	// Allow Stop() to enter ms.shutdown() before releasing the in-flight scrape.
	time.Sleep(50 * time.Millisecond)
	close(release)

	select {
	case <-stopDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Server.Stop() timed out waiting on in-flight /metrics scrape")
	}
	if err := <-reqErr; err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
}

func TestCollectMetricsSnapshotConcurrentRIBSwap(t *testing.T) {
	srv := New(Config{
		PeersConfig: map[string]PeerConfig{
			"192.0.2.1": {IP: "192.0.2.1", Name: "bgp1"},
			"192.0.2.2": {IP: "192.0.2.2", Name: "bgp2"},
		},
	})
	p := &peer{ip: "192.0.2.1"}
	p.status.Store(uint32(StatusEstablished))
	srv.peers = []*peer{p}
	srv.peerStats["192.0.2.1"] = &persistentPeerStats{flaps: 3}
	srv.peerStats["192.0.2.2"] = &persistentPeerStats{flaps: 5}
	v4 := routing_table.NewIPv4Rib(srv.v4AttrTable)
	v6 := routing_table.NewIPv6Rib(srv.v6AttrTable)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			srv.mutex.Lock()
			p.mutex.Lock()
			if i%2 == 0 {
				p.v4rib = v4
				p.v6rib = v6
			} else {
				p.v4rib = nil
				p.v6rib = nil
			}
			srv.peerStats["192.0.2.1"].flaps++
			p.mutex.Unlock()
			srv.mutex.Unlock()
		}
	}()

	for i := 0; i < 200; i++ {
		snap := srv.collectMetricsSnapshot()
		if len(snap.peers) != 1 || !snap.peers[0].established {
			t.Fatalf("unexpected peers snapshot: %+v", snap.peers)
		}
		if snap.flapsByIP["192.0.2.2"] != 5 {
			t.Fatalf("expected absent peer flaps=5, got %d", snap.flapsByIP["192.0.2.2"])
		}
		if snap.ipv4AttrDedup == nil || snap.ipv6AttrDedup == nil {
			t.Fatalf("expected non-nil attr dedup stats")
		}
	}
	<-done
}
