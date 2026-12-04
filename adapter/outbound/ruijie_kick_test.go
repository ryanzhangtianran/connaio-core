package outbound

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/ruijie"
)

func TestRuijieKicked(t *testing.T) {
	r := &Ruijie{Base: &Base{name: "ruijie-vpn"}, closed: true}
	ended := fmt.Errorf("read: %w", ruijie.ErrSessionEnded)
	lose := func(err error) {
		r.mu.Lock()
		r.noteLost(err)
		r.mu.Unlock()
	}
	lose(errors.New("i/o timeout"))
	lose(ended)
	lose(ended)
	if r.kicked || r.waiting() {
		t.Fatalf("paused after %d kicks", len(r.kicks))
	}
	if st := r.Status(); st.Kicks != 2 || st.LastKick.IsZero() {
		t.Fatalf("status reports %d kicks, last %v", st.Kicks, st.LastKick)
	}
	r.kicks = append([]time.Time{time.Now().Add(-kickWindow - time.Minute)}, r.kicks...)
	lose(ended)
	if !r.kicked || !r.waiting() || !r.Status().Kicked {
		t.Fatalf("not paused after %d kicks in the window: %v", len(r.kicks), r.kicks)
	}
	r.Reconnect()
	if r.kicked || r.lastError != nil || len(r.kicks) != 0 {
		t.Fatal("Reconnect left the pause")
	}
}
