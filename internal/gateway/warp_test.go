package gateway

import (
	"testing"
	"time"
)

func TestWarpClientCacheReusesEntryPerExit(t *testing.T) {
	cache := newWarpClientCache(2, time.Minute)
	built := 0
	build := func() (*warpClientEntry, error) {
		built++
		return &warpClientEntry{}, nil
	}
	first, err := cache.get("exit-a", build)
	if err != nil {
		t.Fatal(err)
	}
	second, err := cache.get("exit-a", build)
	if err != nil {
		t.Fatal(err)
	}
	if built != 1 {
		t.Fatalf("built %d entries, want 1", built)
	}
	if first != second {
		t.Fatal("same exit should reuse the cached clients")
	}
	if _, err := cache.get("exit-b", build); err != nil {
		t.Fatal(err)
	}
	if built != 2 {
		t.Fatalf("built %d entries, want 2", built)
	}
}

func TestWarpClientCacheEvictsOldest(t *testing.T) {
	cache := newWarpClientCache(2, time.Minute)
	build := func() (*warpClientEntry, error) { return &warpClientEntry{}, nil }
	oldest, err := cache.get("oldest", build)
	if err != nil {
		t.Fatal(err)
	}
	oldest.usedAt = time.Now().Add(-time.Hour)
	if _, err := cache.get("newer", build); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.get("newest", build); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.entries["oldest"]; ok {
		t.Fatal("oldest entry should be evicted when the cache is full")
	}
	if len(cache.entries) != 2 {
		t.Fatalf("cache holds %d entries, want 2", len(cache.entries))
	}
}

func TestWarpClientCacheExpiresIdleEntries(t *testing.T) {
	cache := newWarpClientCache(4, time.Millisecond)
	build := func() (*warpClientEntry, error) { return &warpClientEntry{}, nil }
	if _, err := cache.get("stale", build); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := cache.get("fresh", build); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.entries["stale"]; ok {
		t.Fatal("idle entry should expire")
	}
}

func TestWarpClientCacheCloseAll(t *testing.T) {
	cache := newWarpClientCache(4, time.Minute)
	build := func() (*warpClientEntry, error) { return &warpClientEntry{}, nil }
	if _, err := cache.get("a", build); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.get("b", build); err != nil {
		t.Fatal(err)
	}
	cache.closeAll()
	if len(cache.entries) != 0 {
		t.Fatalf("cache holds %d entries after closeAll", len(cache.entries))
	}
}
