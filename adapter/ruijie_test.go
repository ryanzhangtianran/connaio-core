package adapter

import "testing"

func TestRuijieMTUParse(t *testing.T) {
	for _, tc := range []struct {
		mtu any
		ok  bool
	}{
		{0, true}, {68, true}, {1280.0, true}, {"1400", true}, {4096, true},
		{-1, false}, {67, false}, {4097, false}, {1380.5, false}, {"bad", false},
	} {
		p, err := ParseProxy(map[string]any{
			"type": "ruijie", "name": "test", "server": "vpn.example",
			"username": "test", "password": "test", "mtu": tc.mtu,
		})
		if (err == nil) != tc.ok {
			t.Errorf("mtu %v: expected valid=%t, got error %v", tc.mtu, tc.ok, err)
		}
		if err == nil {
			_ = p.Close()
		}
	}
}
