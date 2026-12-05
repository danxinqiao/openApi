package rotation

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"opencode2api/internal/config"
)

func newTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rotation.json")
	m, err := New(path, config.RotationConfig{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m, path
}

func TestGroupIDFromAliasIndex(t *testing.T) {
	m, _ := newTestManager(t)
	if got := m.GroupID("sota"); got != "sota" {
		t.Fatalf("GroupID(sota) = %q, want sota", got)
	}
	if got := m.GroupID("sweet"); got != "sweet" {
		t.Fatalf("GroupID(sweet) = %q, want sweet", got)
	}
	if got := m.GroupID("nope"); got != "" {
		t.Fatalf("GroupID(nope) = %q, want empty", got)
	}
}

func TestFirstOutputSecondsWithoutSnapshot(t *testing.T) {
	m, _ := newTestManager(t)
	if got := m.FirstOutputSeconds(); got != 30 {
		t.Fatalf("FirstOutputSeconds = %d, want 30", got)
	}
	m.Configure(config.RotationConfig{FirstOutputSeconds: 7})
	if got := m.FirstOutputSeconds(); got != 7 {
		t.Fatalf("FirstOutputSeconds after Configure = %d, want 7", got)
	}
}

func TestSnapshotIsDeepCopy(t *testing.T) {
	m, _ := newTestManager(t)
	m.Sync(map[string]bool{"glm-5.3": true})
	s := m.Snapshot()
	if len(s.Groups) != 2 || len(s.Groups[0].Order) == 0 {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
	s.Groups[0].Order[0] = "mutated"
	s.Groups[0].Paused["glm-5.3"] = time.Now()
	s.Groups[0].Available["glm-5.3"] = false
	s.Attempts = append(s.Attempts, Attempt{Request: "mutated"})

	again := m.Snapshot()
	if again.Groups[0].Order[0] == "mutated" {
		t.Fatal("Snapshot leaked the order slice")
	}
	if _, ok := again.Groups[0].Paused["glm-5.3"]; ok {
		t.Fatal("Snapshot leaked the paused map")
	}
	if !again.Groups[0].Available["glm-5.3"] {
		t.Fatal("Snapshot leaked the available map")
	}
	if len(again.Attempts) != 0 {
		t.Fatal("Snapshot leaked the attempts slice")
	}
}

func TestRecordPersistsOnClose(t *testing.T) {
	m, path := newTestManager(t)
	m.Record(Attempt{Request: "req-1", Alias: "sota", Model: "glm-5.3", Number: 1, Outcome: "success"})
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	var state Snapshot
	if err := json.Unmarshal(b, &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(state.Attempts) != 1 || state.Attempts[0].Request != "req-1" {
		t.Fatalf("attempt not persisted: %+v", state.Attempts)
	}
}

func TestManualPersistsBeforeReturn(t *testing.T) {
	m, path := newTestManager(t)
	m.Sync(map[string]bool{"glm-5.3": true})
	if err := m.Manual("sota", "glm-5.3"); err != nil {
		t.Fatalf("Manual: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	var state Snapshot
	if err := json.Unmarshal(b, &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(state.Groups) != 2 || state.Groups[0].Current != "glm-5.3" {
		t.Fatalf("manual switch not persisted: %+v", state.Groups)
	}
}

func TestGroupIDConcurrentWithConfigure(t *testing.T) {
	m, _ := newTestManager(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				_ = m.GroupID("sota")
			}
		}()
	}
	for i := 0; i < 50; i++ {
		m.Configure(config.RotationConfig{})
	}
	wg.Wait()
}
