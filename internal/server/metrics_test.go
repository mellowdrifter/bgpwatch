package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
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
