package ruijie

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestWakeProbe(t *testing.T) {
	for _, reply := range []bool{true, false} {
		now := time.Now()
		s := &Session{cfgDone: true, lastRecv: now, heartbeatInterval: 30 * time.Second, heartbeatHold: 180 * time.Second, receivedFrames: 3}
		var h heartbeatState
		tick := func(delta time.Duration, wantPing bool, wantErr error) {
			t.Helper()
			now = now.Add(delta)
			ping, err := h.tick(s, now)
			if ping != wantPing || !errors.Is(err, wantErr) {
				t.Fatalf("after %v (reply=%v): ping=%v err=%v", delta, reply, ping, err)
			}
		}
		tick(0, true, nil)
		// A long sleep can already exceed the normal hold time.
		tick(time.Hour, true, nil)
		tick(time.Second, false, nil)
		tick(time.Second, true, nil)
		if reply {
			s.receivedFrames++
			for range 29 {
				tick(time.Second, false, nil)
			}
			tick(time.Second, true, nil)
		} else {
			tick(2*time.Second, true, nil)
			tick(2*time.Second, true, nil)
			tick(2*time.Second, false, ErrWakeProbe)
		}
	}
}

func TestWakeProbeWallClock(t *testing.T) {
	now := time.Now()
	s := &Session{cfgDone: true, lastRecv: now, heartbeatInterval: 30 * time.Second}
	h := heartbeatState{lastWall: now.Round(0).Add(-time.Minute), lastPing: now}
	if ping, err := h.tick(s, now); !ping || err != nil {
		t.Fatalf("monotonic clock paused during sleep: ping=%v err=%v", ping, err)
	}
	if ping, err := h.tick(s, now.Add(time.Minute)); !ping || err != nil {
		t.Fatalf("second sleep during probe: ping=%v err=%v", ping, err)
	}
}

func TestWakeFailureNotifiesIdleSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, peer := net.Pipe()
	defer peer.Close()
	s := &Session{ctx: ctx, cancel: cancel, conn: client}
	called := make(chan struct{})
	s.OnWakeFailure(func() { close(called) })
	s.fail(ErrWakeProbe)
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("idle session did not request reconnect")
	}
}
