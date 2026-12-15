package executor

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func TestProcessTunConfig(t *testing.T) {
	cfg, err := ParseWithBytes([]byte(`
mixed-port: 7899
rules:
  - MATCH,DIRECT
capture:
  mode: process-tun
  processes: [ghostty]
`))
	require.NoError(t, err)
	require.True(t, cfg.General.Tun.Enable)
	require.Empty(t, cfg.General.Tun.DNSHijack, "DNS stays with the system")
	require.True(t, cfg.Sniffer.Enable)
	require.Len(t, cfg.Sniffer.Sniffers, 3)
	require.Equal(t, C.CaptureFilter, cfg.Rules[0].RuleType())
}

func TestProcessTunRuleSet(t *testing.T) {
	const cfg = `capture: {mode: process-tun, rule-set: apps}
rules: ["MATCH,REJECT"]
`
	_, err := ParseWithBytes([]byte(cfg))
	require.ErrorContains(t, err, "capture.rule-set")
	c, err := ParseWithBytes([]byte(cfg + `rule-providers:
  apps: {type: inline, behavior: classical, payload: ["PROCESS-ANCESTOR,My App", "PROCESS-ANCESTOR,Terminal"]}
`))
	require.NoError(t, err)
	require.Len(t, c.Rules, 2)
	filter := c.Rules[0]
	require.Equal(t, C.CaptureFilter, filter.RuleType())
	require.Equal(t, "apps", filter.Payload())
	require.Equal(t, []string{"apps"}, filter.ProviderNames())
	for _, tc := range []struct {
		path, parent string
		bypass       bool
	}{
		{"My App", "", false}, {"child", "terminal", false}, {"other", "", true},
	} {
		m := &C.Metadata{Type: C.TUN, ProcessPath: tc.path, ProcessAncestors: []string{tc.parent}}
		bypass, target := filter.Match(m, C.RuleMatchHelper{})
		require.Equal(t, tc.bypass, bypass)
		require.Equal(t, "DIRECT", target)
	}
	bypass, _ := filter.Match(&C.Metadata{Type: C.HTTP}, C.RuleMatchHelper{})
	require.False(t, bypass)
}
