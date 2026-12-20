package demo

import (
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/peer"
)

type syncState struct {
	version uint64
	errs    uint64
	peers   map[string]struct{}
}

// sync mirrors the store into observable state. A real daemon hooks the same
// two calls (peer registry, telemetry.ObserveReload) into its reload path;
// the demo polls because its providers are unaware of metrics.
func (d *Demo) sync(st *syncState) {
	if n := d.Store.Errors(); n > st.errs {
		for ; st.errs < n; st.errs++ {
			d.Metrics.ObserveReload(d.source, 0, d.Store.LastError())
		}
	}
	snap := d.Store.Load()
	if snap == nil || snap.Version == st.version {
		return
	}
	st.version = snap.Version
	d.Metrics.ObserveReload(d.source, float64(time.Now().Unix()), nil)

	// The demo has no real peers: report every configured peer as up and
	// forget the ones removed from the configuration.
	current := make(map[string]struct{}, len(snap.Value.Peers))
	for _, p := range snap.Value.Peers {
		current[p.Name] = struct{}{}
		if _, ok := st.peers[p.Name]; !ok {
			d.Registry.Register(p.Name)
		}
		d.Registry.SetState(p.Name, peer.Up)
		d.Registry.ObserveRTT(p.Name, 5*time.Millisecond)
		d.Metrics.PeerUp.WithLabelValues(Protocol, p.Name).Set(1)
		d.Metrics.PeerRTT.WithLabelValues(Protocol, p.Name).Set(0.005)
	}
	for name := range st.peers {
		if _, ok := current[name]; !ok {
			d.Registry.Remove(name)
			d.Metrics.PeerUp.DeleteLabelValues(Protocol, name)
			d.Metrics.PeerRTT.DeleteLabelValues(Protocol, name)
		}
	}
	st.peers = current
}
