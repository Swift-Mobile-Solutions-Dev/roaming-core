package peer

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if _, ok := r.Get("p"); ok || r.IsUp("p") {
		t.Fatal("unknown peer must not be up")
	}
	r.Register("p")
	if i, _ := r.Get("p"); i.State != Down {
		t.Fatal("default state must be Down")
	}
	r.SetState("p", Up)
	r.ObserveRTT("p", 5*time.Millisecond)
	r.RecordRestart("p")
	i, _ := r.Get("p")
	if i.State != Up || i.RTT != 5*time.Millisecond || i.Restarts != 1 || i.LastSeen.IsZero() {
		t.Fatalf("bad info %+v", i)
	}
	r.SetState("p", Degraded)
	if r.IsUp("p") || Degraded.String() != "degraded" || Up.String() != "up" || Down.String() != "down" {
		t.Fatal("state")
	}
	r.SetState("a", Up)
	if l := r.List(); len(l) != 2 || l[0].Name != "a" {
		t.Fatalf("list %+v", l)
	}
	r.Remove("a")
	if len(r.List()) != 1 {
		t.Fatal("remove")
	}
}

func TestRegistryConcurrent(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				n := fmt.Sprintf("p%d", i%5)
				r.SetState(n, State(i%3))
				r.ObserveRTT(n, time.Duration(i))
				r.RecordRestart(n)
				r.Touch(n)
				_, _ = r.Get(n)
				_ = r.List()
			}
		}()
	}
	wg.Wait()
	var total uint64
	for _, i := range r.List() {
		total += i.Restarts
	}
	if total != 8*200 {
		t.Fatalf("restarts = %d", total)
	}
}
