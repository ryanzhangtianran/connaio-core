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

func TestRuijieCloseReasonAcrossReload(t *testing.T) {
	r := &Ruijie{Base: &Base{name: "test"}, closed: true}
	for _, code := range []byte{3, 137, 137} {
		r.noteLost(fmt.Errorf("wrapped: %w", &ruijie.SessionEndError{Reason: code}))
	}
	next := &Ruijie{Base: &Base{name: "test"}, closed: true}
	r.handOver(next)
	st := next.Status()
	if !st.Kicked || st.LastReason == nil || *st.LastReason != 137 || st.Kicks != 3 || st.Error != errRuijiePaused.Error() {
		t.Fatalf("incorrect pause: %+v", st)
	}
	next.Reconnect()
	if next.Status().LastReason != nil {
		t.Fatal("stale reason after manual reconnect")
	}
}

func TestRuijieWakeRetry(t *testing.T) {
	r := &Ruijie{lastTry: time.Now(), lastError: fmt.Errorf("tunnel lost: %w", ruijie.ErrWakeProbe)}
	if r.waiting() {
		t.Fatal("wake probe should allow immediate reconnect")
	}
	r.kicked = true
	if !r.waiting() {
		t.Fatal("wake bypassed gateway pause")
	}
	r.kicked = false
	r.lastError = errors.New("login failed")
	if !r.waiting() {
		t.Fatal("failed login should still back off")
	}
}
