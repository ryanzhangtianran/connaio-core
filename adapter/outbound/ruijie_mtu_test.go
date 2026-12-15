package outbound

import (
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/ruijie"
)

func TestRuijieMTUReload(t *testing.T) {
	makeNode := func(mtu int) *Ruijie {
		t.Helper()
		r, err := NewRuijie(RuijieOption{Name: "test", Server: "vpn.example", UserName: "test", MTU: mtu})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if got := makeNode(0).option.MTU; got != 1380 {
		t.Fatalf("default MTU = %d", got)
	}
	for _, tc := range []struct {
		from, to int
		reuse    bool
	}{
		{0, 1380, true},
		{1280, 1280, true},
		{0, 1280, false},
		{1400, 0, false},
	} {
		r, next := makeNode(tc.from), makeNode(tc.to)
		r.connecting, r.done = true, make(chan struct{})
		r.kicks = []time.Time{time.Now()}
		r.handOver(next)
		if next.connecting != tc.reuse || (r.successor == next) != tc.reuse || (next.done == r.done) != tc.reuse {
			t.Errorf("incorrect login handover for MTU %d -> %d", tc.from, tc.to)
		}
		if len(next.kicks) != 1 {
			t.Error("lost gateway disconnect history")
		}
	}

	r, next := makeNode(0), makeNode(1380)
	session := &ruijie.Session{}
	r.session = session
	r.handOver(next)
	if next.session != session || r.session != nil {
		t.Error("explicit default MTU interrupted the live session")
	}
}
