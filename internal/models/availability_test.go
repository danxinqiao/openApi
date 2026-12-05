package models

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestRegistry(t *testing.T) (*AvailabilityRegistry, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "availability.json")
	r, err := AvailabilityStore(path)
	if err != nil {
		t.Fatalf("AvailabilityStore: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, path
}

func readAvailability(t *testing.T, path string) map[string]Availability {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read availability: %v", err)
	}
	var items map[string]Availability
	if err := json.Unmarshal(b, &items); err != nil {
		t.Fatalf("decode availability: %v", err)
	}
	return items
}

func TestPassiveObservationPersistsOnClose(t *testing.T) {
	r, path := newTestRegistry(t)
	now := time.Now().UTC()
	if err := r.RecordPassiveObservation("m1", true, 200, "", "anonymous", now); err != nil {
		t.Fatalf("RecordPassiveObservation: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	items := readAvailability(t, path)
	item, ok := items["m1"]
	if !ok {
		t.Fatal("passive observation not persisted")
	}
	if item.Disabled || item.Reason != "passive_traffic_succeeded" {
		t.Fatalf("unexpected persisted item: %+v", item)
	}
}

func TestPassiveTransientFailureDoesNotDisable(t *testing.T) {
	r, _ := newTestRegistry(t)
	if err := r.RecordPassiveObservation("m1", false, 500, "internal error", "anonymous", time.Now().UTC()); err != nil {
		t.Fatalf("RecordPassiveObservation: %v", err)
	}
	if item := r.Get("m1"); item.Disabled {
		t.Fatalf("transient failure disabled the model: %+v", item)
	}
}

func TestSetManualPersistsBeforeReturn(t *testing.T) {
	r, path := newTestRegistry(t)
	if err := r.SetManual("m1", true, time.Now().UTC()); err != nil {
		t.Fatalf("SetManual: %v", err)
	}
	items := readAvailability(t, path)
	item, ok := items["m1"]
	if !ok || !item.Manual || item.Reason != "manually_enabled" {
		t.Fatalf("manual state not persisted: %+v", item)
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	r, _ := newTestRegistry(t)
	if err := r.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
