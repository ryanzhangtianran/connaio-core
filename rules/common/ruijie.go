package common

import (
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/ruijie"
)

// Ruijie matches what the named Ruijie outbound's gateway routes (TLV 0x89
// ranges advertised during tunnel negotiation). Nothing matches until the
// tunnel is up; a match attempt starts the login if it isn't.
type Ruijie struct {
	Base
	name    string
	adapter string
}

func NewRuijie(name, adapter string) *Ruijie {
	return &Ruijie{name: name, adapter: adapter}
}

func (r *Ruijie) RuleType() C.RuleType { return C.RuijieRule }
func (r *Ruijie) Adapter() string      { return r.adapter }
func (r *Ruijie) Payload() string      { return r.name }

func (r *Ruijie) Match(metadata *C.Metadata, _ C.RuleMatchHelper) (bool, string) {
	rj := ruijie.LookupRouter(r.name)
	if rj == nil {
		return false, r.adapter
	}
	routing := rj.Routing()
	if routing == nil {
		return false, r.adapter
	}
	if host := metadata.RuleHost(); host != "" && routing.MatchHost(host) {
		return true, r.adapter
	}
	return routing.MatchIP(metadata.DstIP, metadata.DstPort, metadata.NetWork.String()), r.adapter
}

var _ C.Rule = (*Ruijie)(nil)
