package mihomo

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestExitPoolPersistsOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exit-pool.json")
	pool := newExitPool(path, nil)

	const ip = "2001:db8:1:2::1"
	pool.observe(ip)
	if !pool.retire(ip, "rate_limit") {
		t.Fatal("retire reported the address as already retired")
	}
	pool.Close()

	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pool file: %v", err)
	}
	var file exitPoolFile
	if err := json.Unmarshal(body, &file); err != nil {
		t.Fatalf("unmarshal pool file: %v", err)
	}
	entry, ok := file.Entries[ip]
	if !ok {
		t.Fatalf("pool file does not contain %s: %+v", ip, file.Entries)
	}
	if !entry.Retired || entry.Reason != "rate_limit" {
		t.Fatalf("persisted entry = %+v, want retired with rate_limit", entry)
	}
	prefix := exitPrefixOf(ip)
	if file.Prefixes[prefix] == nil {
		t.Fatalf("pool file does not contain prefix %s: %+v", prefix, file.Prefixes)
	}
	if file.Day == "" {
		t.Fatal("pool file has no day")
	}
}

func TestExitPoolCloseIsIdempotent(t *testing.T) {
	pool := newExitPool(filepath.Join(t.TempDir(), "exit-pool.json"), nil)
	pool.observe("2001:db8:1:2::2")
	pool.Close()
	pool.Close()
}

func TestExitPoolFileCopyDoesNotAliasLiveEntries(t *testing.T) {
	pool := newExitPool("", nil)
	const ip = "2001:db8:1:2::3"
	pool.observe(ip)

	pool.mu.Lock()
	file := pool.fileLocked()
	pool.mu.Unlock()

	pool.mu.Lock()
	pool.entries[ip].Seen = 99
	pool.mu.Unlock()

	if file.Entries[ip].Seen == 99 {
		t.Fatal("snapshot aliases the live entry")
	}
}

func TestExitPoolObserveAfterCloseDoesNotPanic(t *testing.T) {
	pool := newExitPool(filepath.Join(t.TempDir(), "exit-pool.json"), nil)
	pool.Close()
	pool.observe("2001:db8:1:2::4")
}
