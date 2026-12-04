package ruijie

import "sync"

// Router is what the RUIJIE rule needs from a Ruijie outbound: the gateway's
// routing while the tunnel is up, or nil otherwise (which starts a login).
type Router interface {
	Routing() *Routing
}

var routers struct {
	sync.Mutex
	byName map[string]Router
}

// SetRouters replaces the registry with the applied config's Ruijie outbounds.
func SetRouters(byName map[string]Router) {
	routers.Lock()
	defer routers.Unlock()
	routers.byName = byName
}

// Routers returns the registry map as last applied.
func Routers() map[string]Router {
	routers.Lock()
	defer routers.Unlock()
	return routers.byName
}

// LookupRouter finds a registered Ruijie outbound by name.
func LookupRouter(name string) Router {
	routers.Lock()
	defer routers.Unlock()
	return routers.byName[name]
}
