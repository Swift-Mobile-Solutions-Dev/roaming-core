package yamlprovider

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Swift-Mobile-Solutions-Dev/roaming-core/pkg/config"
)

func yamlFor(peer string) []byte {
	return []byte("peers:\n  - {name: " + peer + ", address: 192.0.2.1}\n")
}

func writeFile(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout waiting for condition")
}

func peerName(s *config.Store[*config.Config]) string {
	snap := s.Load()
	if snap == nil || len(snap.Value.Peers) == 0 {
		return ""
	}
	return snap.Value.Peers[0].Name
}

func start(t *testing.T, path string) (*config.Store[*config.Config], *Provider[*config.Config]) {
	t.Helper()
	store := config.NewStore[*config.Config]()
	p := NewConfig(path, store, WithDebounce(20*time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return store, p
}

func TestFsnotifyReloadAndMalformedKeepsLKG(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, path, yamlFor("one"))
	store, _ := start(t, path)
	if peerName(store) != "one" {
		t.Fatal("initial load")
	}

	writeFile(t, path, []byte("peers: [\n"))
	waitFor(t, func() bool { return store.Errors() >= 1 })
	if peerName(store) != "one" {
		t.Fatal("malformed YAML must keep last-known-good")
	}

	writeFile(t, path, yamlFor("two"))
	waitFor(t, func() bool { return peerName(store) == "two" })
}

func TestAtomicRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	writeFile(t, path, yamlFor("one"))
	store, _ := start(t, path)
	tmp := filepath.Join(dir, "config.yaml.tmp")
	writeFile(t, tmp, yamlFor("renamed"))
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return peerName(store) == "renamed" })
}

func TestSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	mk := func(d, peer string) {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, d, "config.yaml"), yamlFor(peer))
	}
	mk("v1", "k8s-one")
	mk("v2", "k8s-two")
	if err := os.Symlink("v1", filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/config.yaml", filepath.Join(dir, "config.yaml")); err != nil {
		t.Fatal(err)
	}
	store, _ := start(t, filepath.Join(dir, "config.yaml"))
	if peerName(store) != "k8s-one" {
		t.Fatal("initial")
	}
	// Kubernetes-style swap: new symlink renamed over ..data.
	if err := os.Symlink("v2", filepath.Join(dir, "..data_tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return peerName(store) == "k8s-two" })
}

func TestSIGHUP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, path, yamlFor("one"))
	store := config.NewStore[*config.Config]()
	// Huge debounce so only SIGHUP can explain the reload.
	p := NewConfig(path, store, WithDebounce(time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, yamlFor("hup"))
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return peerName(store) == "hup" })
}

func TestConcurrentReadsDuringReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	writeFile(t, path, yamlFor("p0"))
	store, p := start(t, path)

	var stop atomic.Bool
	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				snap := store.Load()
				if snap == nil || len(snap.Value.Peers) != 1 {
					bad.Add(1)
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		if i%5 == 0 {
			writeFile(t, path, []byte("peers: [\n"))
		} else {
			writeFile(t, path, yamlFor("p"))
		}
		_ = p.Reload()
		if i%10 == 0 {
			_ = syscall.Kill(syscall.Getpid(), syscall.SIGHUP)
		}
	}
	stop.Store(true)
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("readers observed %d nil/invalid snapshots", bad.Load())
	}
}

func TestStartFailsOnBadInitial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store := config.NewStore[*config.Config]()
	p := NewConfig(path, store)
	if err := p.Start(context.Background()); err == nil {
		t.Fatal("missing file must fail Start")
	}
	if store.Load() != nil || store.Errors() != 1 {
		t.Fatal("no snapshot expected")
	}
}
