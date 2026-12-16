package server

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/mellowdrifter/bgpwatch/internal/bgp"
)

func TestReceiveEoR_ConcurrentFamilies(t *testing.T) {
	for i := 0; i < 20; i++ {
		srv := New(Config{Quiet: true})
		c1, c2 := net.Pipe()
		p := &peer{
			server: srv,
			conn:   c1,
			ip:     "192.0.2.50",
			param: bgp.Parameters{
				AddrFamilies: []bgp.Addr{
					{AFI: 1, SAFI: 1},
					{AFI: 2, SAFI: 1},
				},
			},
		}
		p.status.Store(uint32(StatusWaitingForEOR))

		srv.mutex.Lock()
		srv.peers = []*peer{p}
		srv.mutex.Unlock()

		if err := srv.grManager.ProcessCapExchange(context.Background(), p.ip, p.param); err != nil {
			t.Fatalf("ProcessCapExchange: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := srv.grManager.ReceiveEoR(context.Background(), p.ip, Family{AFI: 1, SAFI: 1}); err != nil {
				t.Errorf("ReceiveEoR v4: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if err := srv.grManager.ReceiveEoR(context.Background(), p.ip, Family{AFI: 2, SAFI: 1}); err != nil {
				t.Errorf("ReceiveEoR v6: %v", err)
			}
		}()
		wg.Wait()

		p.mutex.Lock()
		if p.eorFallbackTimer != nil {
			p.eorFallbackTimer.Stop()
		}
		if p.restartTimer != nil {
			p.restartTimer.Stop()
		}
		p.mutex.Unlock()
		_ = c1.Close()
		_ = c2.Close()
	}
}
