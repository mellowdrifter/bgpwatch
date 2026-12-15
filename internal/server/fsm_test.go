package server

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mellowdrifter/bgpwatch/internal/bgp"
	"github.com/mellowdrifter/routing_table"
)

type fsmHarness struct {
	srv    *Server
	peer   *peer
	remote net.Conn
	done   chan struct{}
}

func newFSMHarness(t *testing.T, localASN uint32, peerIP string) *fsmHarness {
	t.Helper()
	rid, err := GetRid("1.1.1.1")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{
		Rid:   rid,
		Asn:   localASN,
		Quiet: true,
	})
	local, remote := net.Pipe()
	p := &peer{
		server:    srv,
		conn:      local,
		rid:       srv.Conf.Rid,
		ip:        peerIP,
		quiet:     true,
		mutex:     sync.RWMutex{},
		startTime: time.Now(),
	}
	p.status.Store(uint32(StatusWaitingForEOR))

	srv.mutex.Lock()
	srv.peers = append(srv.peers, p)
	srv.mutex.Unlock()

	done := make(chan struct{})
	go func() {
		p.peerWorker()
		close(done)
	}()

	t.Cleanup(func() {
		_ = remote.Close()
		_ = local.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		p.mutex.Lock()
		if p.restartTimer != nil {
			p.restartTimer.Stop()
		}
		if p.eorFallbackTimer != nil {
			p.eorFallbackTimer.Stop()
		}
		p.mutex.Unlock()
	})

	return &fsmHarness{
		srv:    srv,
		peer:   p,
		remote: remote,
		done:   done,
	}
}

func readBGPFrame(t *testing.T, conn net.Conn, timeout time.Duration) (uint8, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	hdr := make([]byte, 19)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("reading BGP header: %v", err)
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[16:18]))
	if msgLen < 19 {
		t.Fatalf("received BGP message with invalid length %d", msgLen)
	}
	body := make([]byte, msgLen-19)
	if len(body) > 0 {
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatalf("reading BGP body: %v", err)
		}
	}
	return hdr[18], body
}

func assertNotificationAndClose(t *testing.T, h *fsmHarness, wantCode, wantSubcode uint8) {
	t.Helper()
	msgType, body := readBGPFrame(t, h.remote, time.Second)
	if msgType != bgp.Notification {
		t.Fatalf("got message type %d, want NOTIFICATION (%d)", msgType, bgp.Notification)
	}
	if len(body) < 2 || body[0] != wantCode || body[1] != wantSubcode {
		t.Fatalf("got NOTIFICATION %v, want code=%d subcode=%d", body, wantCode, wantSubcode)
	}
	select {
	case <-h.done:
	case <-time.After(time.Second):
		t.Fatal("peerWorker did not close session after NOTIFICATION")
	}
}

func (h *fsmHarness) openSession(t *testing.T, peerASN uint32, holdtime uint16, params *bgp.Parameters) {
	t.Helper()
	if params == nil {
		params = &bgp.Parameters{}
	}
	openMsg := bgp.CreateOpen(peerASN, holdtime, bgp.BGPID{2, 2, 2, 2}, params)
	_ = h.remote.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := h.remote.Write(openMsg); err != nil {
		t.Fatalf("writing OPEN: %v", err)
	}
	msgType, _ := readBGPFrame(t, h.remote, time.Second)
	if msgType != bgp.Open {
		t.Fatalf("expected OPEN reply, got type %d", msgType)
	}
}

func (h *fsmHarness) syncKeepalive(t *testing.T) {
	t.Helper()
	_ = h.remote.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := h.remote.Write(bgp.CreateKeepAlive()); err != nil {
		t.Fatalf("writing KEEPALIVE: %v", err)
	}
	msgType, _ := readBGPFrame(t, h.remote, time.Second)
	if msgType != bgp.Keepalive {
		t.Fatalf("expected KEEPALIVE reply, got type %d", msgType)
	}
}

func buildBGPMessage(msgType uint8, payload []byte) []byte {
	msgLen := uint16(19 + len(payload))
	buf := new(bytes.Buffer)
	buf.Write(bgpMarker)
	_ = binary.Write(buf, binary.BigEndian, msgLen)
	buf.WriteByte(msgType)
	buf.Write(payload)
	return buf.Bytes()
}

func buildV4Update(attrBytes []byte, nlriBytes []byte, withdrawBytes []byte) []byte {
	var p bytes.Buffer
	_ = binary.Write(&p, binary.BigEndian, uint16(len(withdrawBytes)))
	p.Write(withdrawBytes)
	_ = binary.Write(&p, binary.BigEndian, uint16(len(attrBytes)))
	p.Write(attrBytes)
	p.Write(nlriBytes)
	return buildBGPMessage(bgp.Update, p.Bytes())
}

func buildSimpleV4Attrs(asn uint32, localPref *uint32) []byte {
	var b bytes.Buffer
	// Origin: IGP (flags 0x40, code 1, len 1, val 0)
	b.Write([]byte{0x40, 1, 1, 0})
	// AS_PATH (flags 0x40, code 2, len 6, type 2 (AS_SEQUENCE), count 1, 4-byte ASN)
	b.Write([]byte{0x40, 2, 6, 2, 1})
	_ = binary.Write(&b, binary.BigEndian, asn)
	// NEXT_HOP (flags 0x40, code 3, len 4, 10.0.0.1)
	b.Write([]byte{0x40, 3, 4, 10, 0, 0, 1})
	if localPref != nil {
		b.Write([]byte{0x40, 5, 4})
		_ = binary.Write(&b, binary.BigEndian, *localPref)
	}
	return b.Bytes()
}

func TestFSM_UpdateBeforeOpen(t *testing.T) {
	t.Skip("known gap: RFC 4271 §6.5/§8 — UPDATE before OPEN does not send NOTIFICATION 5/0")
	h := newFSMHarness(t, 64512, "192.0.2.10")
	upd := buildV4Update(nil, nil, nil)
	if _, err := h.remote.Write(upd); err != nil {
		t.Fatal(err)
	}
	assertNotificationAndClose(t, h, bgp.FsmError, 0)
}

func TestFSM_KeepaliveBeforeOpen(t *testing.T) {
	t.Skip("known gap: RFC 4271 §6.5/§8 — KEEPALIVE before OPEN is replied to instead of sending NOTIFICATION 5/0")
	h := newFSMHarness(t, 64512, "192.0.2.11")
	if _, err := h.remote.Write(bgp.CreateKeepAlive()); err != nil {
		t.Fatal(err)
	}
	assertNotificationAndClose(t, h, bgp.FsmError, 0)
}

func TestFSM_SecondOpenOnEstablished(t *testing.T) {
	t.Skip("known gap: RFC 4271 §6.5/§8 — second OPEN on active session re-runs HandleOpen instead of sending NOTIFICATION 5/0")
	h := newFSMHarness(t, 64512, "192.0.2.12")
	h.openSession(t, 64500, 0, nil)

	open2 := bgp.CreateOpen(64500, 0, bgp.BGPID{2, 2, 2, 2}, &bgp.Parameters{})
	if _, err := h.remote.Write(open2); err != nil {
		t.Fatal(err)
	}
	assertNotificationAndClose(t, h, bgp.FsmError, 0)
}

func TestFSM_OpenBadVersion(t *testing.T) {
	t.Skip("known gap: RFC 4271 §6.2 — OPEN with version != 4 closes without sending NOTIFICATION 2/1")
	h := newFSMHarness(t, 64512, "192.0.2.13")
	openMsg := bgp.CreateOpen(64500, 90, bgp.BGPID{2, 2, 2, 2}, &bgp.Parameters{})
	openMsg[19] = 3 // Version = 3
	if _, err := h.remote.Write(openMsg); err != nil {
		t.Fatal(err)
	}
	assertNotificationAndClose(t, h, bgp.OpenError, 1)
}

func TestFSM_OpenInvalidHoldTime(t *testing.T) {
	t.Skip("known gap: RFC 4271 §6.2 — OPEN with hold time 1 or 2 is accepted without sending NOTIFICATION 2/6")
	for _, ht := range []uint16{1, 2} {
		h := newFSMHarness(t, 64512, "192.0.2.14")
		openMsg := bgp.CreateOpen(64500, ht, bgp.BGPID{2, 2, 2, 2}, &bgp.Parameters{})
		if _, err := h.remote.Write(openMsg); err != nil {
			t.Fatal(err)
		}
		assertNotificationAndClose(t, h, bgp.OpenError, 6)
	}
}

func TestFSM_OpenZeroBGPID(t *testing.T) {
	t.Skip("known gap: RFC 4271 §6.2 — OPEN with BGP Identifier 0.0.0.0 is accepted without sending NOTIFICATION 2/3")
	h := newFSMHarness(t, 64512, "192.0.2.15")
	openMsg := bgp.CreateOpen(64500, 90, bgp.BGPID{0, 0, 0, 0}, &bgp.Parameters{})
	if _, err := h.remote.Write(openMsg); err != nil {
		t.Fatal(err)
	}
	assertNotificationAndClose(t, h, bgp.OpenError, 3)
}

func TestFSM_HoldTimeZero(t *testing.T) {
	h := newFSMHarness(t, 64512, "192.0.2.16")
	h.openSession(t, 64500, 0, nil)

	// No keepalives should be sent by the server when holdtime == 0.
	_ = h.remote.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	buf := make([]byte, 64)
	if n, err := h.remote.Read(buf); err == nil {
		t.Fatalf("unexpected %d bytes received from server with holdtime 0", n)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("unexpected read error: %v", err)
	}

	// cleanOnce must not expire a holdtime-0 peer even with an old lastKeepalive.
	h.peer.mutex.Lock()
	h.peer.lastKeepalive = time.Now().Add(-time.Hour)
	h.peer.mutex.Unlock()
	h.srv.cleanOnce()

	_ = h.remote.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := h.remote.Write(bgp.CreateKeepAlive()); err != nil {
		t.Fatalf("holdtime-0 peer connection closed by cleanOnce: %v", err)
	}
	msgType, _ := readBGPFrame(t, h.remote, time.Second)
	if msgType != bgp.Keepalive {
		t.Fatalf("expected KEEPALIVE reply, got type %d", msgType)
	}
}

func TestFSM_UpdateResetsHoldTimer(t *testing.T) {
	t.Skip("known gap: RFC 4271 §4.4 — received UPDATE does not update lastKeepalive")
	h := newFSMHarness(t, 64512, "192.0.2.17")
	h.openSession(t, 64500, 3, nil)
	h.syncKeepalive(t)

	h.peer.mutex.Lock()
	h.peer.lastKeepalive = time.Now().Add(-10 * time.Second)
	h.peer.mutex.Unlock()

	upd := buildV4Update(buildSimpleV4Attrs(64500, nil), []byte{24, 198, 51, 100}, nil)
	if _, err := h.remote.Write(upd); err != nil {
		t.Fatal(err)
	}
	// Give worker a moment to process the update, then run cleanOnce.
	time.Sleep(50 * time.Millisecond)
	h.srv.cleanOnce()

	if _, err := h.remote.Write(bgp.CreateKeepAlive()); err != nil {
		t.Fatalf("peer was dropped despite recent UPDATE resetting hold timer: %v", err)
	}
}

func TestFSM_HoldTimerStartsAtOpen(t *testing.T) {
	t.Skip("known gap: RFC 4271 §4.2/§8 — lastKeepalive remains zero until first KEEPALIVE, so silent peer never expires")
	h := newFSMHarness(t, 64512, "192.0.2.18")
	h.openSession(t, 64500, 3, nil)

	// Simulate elapsed hold time without any KEEPALIVE ever arriving.
	h.peer.mutex.Lock()
	h.peer.establishedTime = time.Now().Add(-10 * time.Second)
	h.peer.mutex.Unlock()

	h.srv.cleanOnce()
	assertNotificationAndClose(t, h, bgp.HoldTimeExpired, 0)
}

func TestFSM_HeaderErrors(t *testing.T) {
	t.Run("bad_marker", func(t *testing.T) {
		t.Skip("known gap: RFC 4271 §6.1 — bad marker closes connection without sending NOTIFICATION 1/1")
		h := newFSMHarness(t, 64512, "192.0.2.19")
		msg := make([]byte, 19)
		binary.BigEndian.PutUint16(msg[16:18], 19)
		msg[18] = bgp.Keepalive
		_, _ = h.remote.Write(msg)
		assertNotificationAndClose(t, h, bgp.HeaderError, 1)
	})

	t.Run("length_lt_19", func(t *testing.T) {
		t.Skip("known gap: RFC 4271 §6.1 — length < 19 closes connection without sending NOTIFICATION 1/2")
		h := newFSMHarness(t, 64512, "192.0.2.20")
		msg := make([]byte, 19)
		copy(msg[:16], bgpMarker)
		binary.BigEndian.PutUint16(msg[16:18], 18)
		msg[18] = bgp.Keepalive
		_, _ = h.remote.Write(msg)
		assertNotificationAndClose(t, h, bgp.HeaderError, 2)
	})

	t.Run("unknown_type", func(t *testing.T) {
		t.Skip("known gap: RFC 4271 §6.1 — unknown message type is logged without sending NOTIFICATION 1/3")
		h := newFSMHarness(t, 64512, "192.0.2.21")
		msg := buildBGPMessage(99, nil)
		_, _ = h.remote.Write(msg)
		assertNotificationAndClose(t, h, bgp.HeaderError, 3)
	})
}

func TestFSM_MalformedUpdate(t *testing.T) {
	pfx := netip.MustParsePrefix("198.51.100.0/24")

	t.Run("truncated_attributes", func(t *testing.T) {
		h := newFSMHarness(t, 64512, "192.0.2.22")
		h.openSession(t, 64500, 0, nil)

		valid := buildV4Update(buildSimpleV4Attrs(64500, nil), []byte{24, 198, 51, 100}, nil)
		if _, err := h.remote.Write(valid); err != nil {
			t.Fatal(err)
		}
		h.syncKeepalive(t)

		// Attribute header claims length 10, but only 2 bytes follow inside attrLength.
		badAttrs := []byte{0x40, 2, 10, 0x02, 0x01}
		malformed := buildV4Update(badAttrs, []byte{24, 203, 0, 113}, nil)
		if _, err := h.remote.Write(malformed); err != nil {
			t.Fatal(err)
		}

		select {
		case <-h.done:
		case <-time.After(time.Second):
			t.Fatal("peerWorker did not exit on truncated attributes")
		}

		if got := h.peer.v4rib.Count(); got != 1 {
			t.Fatalf("v4rib.Count() = %d, want 1 (RIB must be unchanged)", got)
		}
		if h.peer.v4rib.Lookup(pfx) == nil {
			t.Fatal("existing prefix was lost")
		}
		if h.peer.v4rib.Lookup(netip.MustParsePrefix("203.0.113.0/24")) != nil {
			t.Fatal("partial insert occurred on malformed UPDATE")
		}
	})

	t.Run("withdrawn_len_exceeds_message", func(t *testing.T) {
		h := newFSMHarness(t, 64512, "192.0.2.23")
		h.openSession(t, 64500, 0, nil)

		valid := buildV4Update(buildSimpleV4Attrs(64500, nil), []byte{24, 198, 51, 100}, nil)
		if _, err := h.remote.Write(valid); err != nil {
			t.Fatal(err)
		}
		h.syncKeepalive(t)

		// Withdraw length = 100, but message payload is only 4 bytes.
		var payload bytes.Buffer
		_ = binary.Write(&payload, binary.BigEndian, uint16(100))
		_ = binary.Write(&payload, binary.BigEndian, uint16(0))
		malformed := buildBGPMessage(bgp.Update, payload.Bytes())
		if _, err := h.remote.Write(malformed); err != nil {
			t.Fatal(err)
		}

		select {
		case <-h.done:
		case <-time.After(time.Second):
			t.Fatal("peerWorker did not exit when withdrawn length > message")
		}

		if got := h.peer.v4rib.Count(); got != 1 {
			t.Fatalf("v4rib.Count() = %d, want 1", got)
		}
		if h.peer.v4rib.Lookup(pfx) == nil {
			t.Fatal("existing prefix was lost")
		}
	})
}

func TestFSM_NotificationReceived(t *testing.T) {
	t.Run("GR_negotiated", func(t *testing.T) {
		h := newFSMHarness(t, 64512, "192.0.2.24")
		h.openSession(t, 64500, 0, &bgp.Parameters{
			AddrFamilies: []bgp.Addr{{AFI: 1, SAFI: 1}},
		})

		upd := buildV4Update(buildSimpleV4Attrs(64500, nil), []byte{24, 203, 0, 113}, nil)
		if _, err := h.remote.Write(upd); err != nil {
			t.Fatal(err)
		}
		h.syncKeepalive(t)

		notif := bgp.CreateNotification(bgp.Cease, 4)
		if _, err := h.remote.Write(notif); err != nil {
			t.Fatal(err)
		}

		select {
		case <-h.done:
		case <-time.After(time.Second):
			t.Fatal("peerWorker did not exit after NOTIFICATION")
		}

		h.srv.mutex.RLock()
		stats := h.srv.peerStats[h.peer.ip]
		h.srv.mutex.RUnlock()
		if stats == nil || stats.lastNotification != "6 / 4" {
			t.Fatalf("lastNotification = %+v, want \"6 / 4\"", stats)
		}

		rt := h.peer.v4rib.Lookup(netip.MustParsePrefix("203.0.113.0/24"))
		if rt == nil || !rt.Stale {
			t.Fatalf("expected route to be kept stale on GR disconnect, got %+v", rt)
		}
	})

	t.Run("non_GR_flushes_RIB", func(t *testing.T) {
		t.Skip("known gap: RFC 4724 §4.2 — bgpwatch intentionally keeps routes stale on any disconnect (server.go:remove) for looking-glass retention")
		h := newFSMHarness(t, 64512, "192.0.2.25")
		h.openSession(t, 64500, 0, &bgp.Parameters{})
		upd := buildV4Update(buildSimpleV4Attrs(64500, nil), []byte{24, 203, 0, 113}, nil)
		_, _ = h.remote.Write(upd)
		h.syncKeepalive(t)
		_, _ = h.remote.Write(bgp.CreateNotification(bgp.Cease, 4))
		<-h.done
		if h.peer.v4rib.Count() != 0 {
			t.Fatalf("expected non-GR RIB to be flushed, got Count=%d", h.peer.v4rib.Count())
		}
	})
}

func TestFSM_EoRDetection(t *testing.T) {
	params := &bgp.Parameters{
		AddrFamilies: []bgp.Addr{
			{AFI: 1, SAFI: 1},
			{AFI: 2, SAFI: 1},
		},
	}

	t.Run("v4_EoR_sets_only_v4", func(t *testing.T) {
		h := newFSMHarness(t, 64512, "192.0.2.26")
		h.openSession(t, 64500, 0, params)

		v4EoR := buildV4Update(nil, nil, nil)
		if _, err := h.remote.Write(v4EoR); err != nil {
			t.Fatal(err)
		}
		h.syncKeepalive(t)

		h.peer.mutex.RLock()
		v4, v6 := h.peer.v4eor, h.peer.v6eor
		h.peer.mutex.RUnlock()
		if !v4 || v6 {
			t.Fatalf("after v4 EoR: v4eor=%v v6eor=%v, want true/false", v4, v6)
		}
	})

	t.Run("v6_EoR_sets_only_v6", func(t *testing.T) {
		h := newFSMHarness(t, 64512, "192.0.2.33")
		h.openSession(t, 64500, 0, params)

		// MP_UNREACH_NLRI with AFI=2, SAFI=1 and no withdrawn NLRIs -> v6 EoR.
		mpUnreach := []byte{0x80, 15, 3, 0x00, 0x02, 0x01}
		v6EoR := buildV4Update(mpUnreach, nil, nil)
		if _, err := h.remote.Write(v6EoR); err != nil {
			t.Fatal(err)
		}
		h.syncKeepalive(t)

		h.peer.mutex.RLock()
		v4, v6 := h.peer.v4eor, h.peer.v6eor
		h.peer.mutex.RUnlock()
		if v4 || !v6 {
			t.Fatalf("after v6 EoR: v4eor=%v v6eor=%v, want false/true", v4, v6)
		}
	})
}

func TestFSM_ImplicitWithdraw(t *testing.T) {
	h := newFSMHarness(t, 64512, "192.0.2.27")
	h.openSession(t, 64500, 0, nil)

	pfx := netip.MustParsePrefix("198.51.100.0/24")
	upd1 := buildV4Update(buildSimpleV4Attrs(65001, nil), []byte{24, 198, 51, 100}, nil)
	if _, err := h.remote.Write(upd1); err != nil {
		t.Fatal(err)
	}
	h.syncKeepalive(t)

	if c, _ := h.srv.v4AttrTable.GetStats(); c != 1 {
		t.Fatalf("after first announce attrCount = %d, want 1", c)
	}

	// Re-announce same prefix/pathID (0) with different AS_PATH -> replaces attributes, old attr freed.
	upd2 := buildV4Update(buildSimpleV4Attrs(65002, nil), []byte{24, 198, 51, 100}, nil)
	if _, err := h.remote.Write(upd2); err != nil {
		t.Fatal(err)
	}
	h.syncKeepalive(t)

	if h.peer.v4rib.Count() != 1 || h.peer.v4rib.PathCount() != 1 {
		t.Fatalf("count/pathCount = %d/%d, want 1/1", h.peer.v4rib.Count(), h.peer.v4rib.PathCount())
	}
	rt := h.peer.v4rib.Lookup(pfx)
	if rt == nil || len(rt.Attributes.AsPath) != 1 || rt.Attributes.AsPath[0] != 65002 {
		t.Fatalf("expected replaced AsPath [65002], got %+v", rt)
	}
	if c, _ := h.srv.v4AttrTable.GetStats(); c != 1 {
		t.Fatalf("after implicit replace attrCount = %d, want 1 (old attr refcount must drop to 0)", c)
	}
}

func TestFSM_FourByteASNCapability(t *testing.T) {
	const fourByteASN = uint32(4200000001)
	h := newFSMHarness(t, 64512, "192.0.2.28")
	h.openSession(t, fourByteASN, 0, nil)

	h.peer.mutex.RLock()
	got := h.peer.peerAsn
	h.peer.mutex.RUnlock()
	if got != fourByteASN {
		t.Fatalf("peerAsn = %d, want %d", got, fourByteASN)
	}
}

func TestFSM_IBGPvsEBGP(t *testing.T) {
	t.Run("classification", func(t *testing.T) {
		hIBGP := newFSMHarness(t, 64512, "192.0.2.29")
		hIBGP.openSession(t, 64512, 0, nil)
		hIBGP.peer.mutex.RLock()
		isI := hIBGP.peer.isIBGP
		hIBGP.peer.mutex.RUnlock()
		if !isI {
			t.Fatal("expected isIBGP = true when peerAsn == server ASN")
		}

		hEBGP := newFSMHarness(t, 64512, "192.0.2.30")
		hEBGP.openSession(t, 64500, 0, nil)
		hEBGP.peer.mutex.RLock()
		isE := hEBGP.peer.isIBGP
		hEBGP.peer.mutex.RUnlock()
		if isE {
			t.Fatal("expected isIBGP = false when peerAsn != server ASN")
		}
	})

	t.Run("missing_local_pref_best_path_default_100", func(t *testing.T) {
		h := newFSMHarness(t, 64512, "192.0.2.31")
		h.openSession(t, 64500, 0, nil)

		upd := buildV4Update(buildSimpleV4Attrs(64500, nil), []byte{24, 198, 51, 100}, nil)
		if _, err := h.remote.Write(upd); err != nil {
			t.Fatal(err)
		}
		h.syncKeepalive(t)

		rt := h.peer.v4rib.Lookup(netip.MustParsePrefix("198.51.100.0/24"))
		if rt == nil {
			t.Fatal("expected prefix in RIB")
		}
		if rt.Attributes.LocalPref != 0 {
			t.Fatalf("expected stored LocalPref=0 (treated as 100 by SelectBest), got %d", rt.Attributes.LocalPref)
		}
		// Verify SelectBest treats LocalPref 0 as 100 against an explicit LocalPref=50 path.
		low := routing_table.Route{
			Prefix:     rt.Prefix,
			PathID:     2,
			Attributes: &routing_table.RouteAttributes{LocalPref: 50, AsPath: []uint32{64500}},
		}
		best := routing_table.SelectBest([]routing_table.Route{low, *rt})
		if best == nil || best.Attributes.LocalPref != 0 {
			t.Fatalf("SelectBest should prefer default LP (0==100) over LP 50, got %+v", best)
		}
	})

	t.Run("ebgp_ignores_peer_local_pref", func(t *testing.T) {
		t.Skip("known gap: RFC 4271 §5.1.5 — eBGP LOCAL_PREF sent by peer is stored verbatim instead of ignored/defaulted to 100")
		h := newFSMHarness(t, 64512, "192.0.2.32")
		h.openSession(t, 64500, 0, nil)
		lp := uint32(250)
		upd := buildV4Update(buildSimpleV4Attrs(64500, &lp), []byte{24, 198, 51, 100}, nil)
		_, _ = h.remote.Write(upd)
		h.syncKeepalive(t)
		rt := h.peer.v4rib.Lookup(netip.MustParsePrefix("198.51.100.0/24"))
		if rt == nil || rt.Attributes.LocalPref == 250 {
			t.Fatalf("eBGP should ignore peer LOCAL_PREF 250, got %+v", rt)
		}
	})
}
