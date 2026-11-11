//go:build with_gvisor && !no_tailscale

package outbound

import (
	"os"
	"strings"
	"testing"
)

// A node with no hostname takes the computer's, its domain (.local) left off.
func TestMachineName(t *testing.T) {
	h, err := os.Hostname()
	if err != nil {
		t.Skip(err)
	}
	if got := machineName(); got == "" || strings.Contains(got, ".") || !strings.HasPrefix(h, got) {
		t.Fatalf("machineName() = %q, hostname %q", got, h)
	}
}
