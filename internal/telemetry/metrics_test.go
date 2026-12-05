package telemetry

import (
	"sync"
	"testing"
	"time"

	"opencode2api/internal/protocol"
)

func TestMetricsSnapshotAggregatesShards(t *testing.T) {
	monitor := Monitor()
	monitor.Record("/v1/chat/completions", 200, 120*time.Millisecond, &RequestMeta{
		Model: "m1", Tier: "free", Request: "r1", Session: "s1", ServerKeyID: "k1",
		Channel: "anonymous", UsageReported: true,
		Usage: protocol.Usage{Input: 10, Output: 5, Total: 15},
	})
	monitor.Record("/v1/responses", 500, 300*time.Millisecond, &RequestMeta{
		Model: "m2", Tier: "paid", Request: "r2", Session: "s2", ServerKeyID: "k2",
		Channel: "key",
		Usage:   protocol.Usage{Input: 20, Output: 7, Total: 27},
	})
	monitor.Record("/v1/messages", 200, 60*time.Millisecond, &RequestMeta{
		Model: "m1", Request: "r3", Session: "s1", ServerKeyID: "k1", Channel: "anonymous",
	})
	monitor.Record("/unknown", 404, 10*time.Millisecond, nil)

	monitor.RecordAttempt(UpstreamAttempt{Model: "m1", Tier: "free", Channel: "anonymous", KeyID: "k1", Success: true})
	monitor.RecordAttempt(UpstreamAttempt{Model: "m1", Tier: "free", Channel: "anonymous", KeyID: "k1", Success: false})
	monitor.RecordAttempt(UpstreamAttempt{Model: "m2", Tier: "paid", Channel: "key", KeyID: "k2", Success: true})

	snapshot := monitor.Snapshot()
	if snapshot.Lifetime.Total != 4 || snapshot.Lifetime.Success != 2 || snapshot.Lifetime.Errors != 2 {
		t.Fatalf("lifetime = %+v", snapshot.Lifetime)
	}
	if snapshot.Window.Total != 4 || snapshot.Window.Success != 2 || snapshot.Window.Errors != 2 {
		t.Fatalf("window = %+v", snapshot.Window)
	}
	if len(snapshot.Series) != 60 {
		t.Fatalf("series has %d entries, want 60", len(snapshot.Series))
	}
	var seriesTotal, seriesInput uint64
	for _, entry := range snapshot.Series {
		seriesTotal += entry.Total
		seriesInput += entry.InputTokens
	}
	if seriesTotal != 4 || seriesInput != 30 {
		t.Fatalf("series totals = %d/%d, want 4/30", seriesTotal, seriesInput)
	}
	if snapshot.Endpoints["/v1/chat/completions"] != 1 || snapshot.Endpoints["/v1/responses"] != 1 ||
		snapshot.Endpoints["/v1/messages"] != 1 || snapshot.Endpoints["other"] != 1 {
		t.Fatalf("endpoints = %v", snapshot.Endpoints)
	}
	if snapshot.Models["m1"] != 2 || snapshot.Models["m2"] != 1 {
		t.Fatalf("models = %v", snapshot.Models)
	}
	if snapshot.Tiers["free"] != 1 || snapshot.Tiers["paid"] != 1 {
		t.Fatalf("tiers = %v", snapshot.Tiers)
	}
	if snapshot.Statuses["200"] != 2 || snapshot.Statuses["500"] != 1 || snapshot.Statuses["404"] != 1 {
		t.Fatalf("statuses = %v", snapshot.Statuses)
	}

	usage := snapshot.Usage
	if usage.Lifetime.Requests != 2 || usage.Lifetime.Reported != 1 {
		t.Fatalf("usage lifetime requests = %+v", usage.Lifetime)
	}
	if usage.Lifetime.Tokens.Input != 30 || usage.Lifetime.Tokens.Output != 12 || usage.Lifetime.Tokens.Total != 42 {
		t.Fatalf("usage lifetime tokens = %+v", usage.Lifetime.Tokens)
	}
	if usage.Lifetime.Models["m1"].Input != 10 || usage.Lifetime.Models["m2"].Input != 20 {
		t.Fatalf("usage lifetime models = %v", usage.Lifetime.Models)
	}
	if usage.Lifetime.Sessions["s1"].Input != 10 || usage.Lifetime.Sessions["s2"].Input != 20 {
		t.Fatalf("usage lifetime sessions = %v", usage.Lifetime.Sessions)
	}
	if usage.Lifetime.ServerKeys["k1"].Requests != 1 || usage.Lifetime.ServerKeys["k2"].Input != 20 {
		t.Fatalf("usage lifetime server keys = %v", usage.Lifetime.ServerKeys)
	}
	if usage.Window.Requests != 2 || usage.Window.Tokens.Total != 42 {
		t.Fatalf("usage window = %+v", usage.Window)
	}

	upstream := snapshot.Upstream
	if upstream.Lifetime.Total != 3 || upstream.Lifetime.Success != 2 || upstream.Lifetime.Failed != 1 {
		t.Fatalf("upstream lifetime = %+v", upstream.Lifetime)
	}
	if upstream.Lifetime.Tiers["free"].Total != 2 || upstream.Lifetime.Channels["key"].Total != 1 {
		t.Fatalf("upstream tiers = %v channels = %v", upstream.Lifetime.Tiers, upstream.Lifetime.Channels)
	}
	if upstream.Lifetime.Keys["k1"].Success != 1 || upstream.Lifetime.Keys["k1"].Failed != 1 {
		t.Fatalf("upstream keys = %v", upstream.Lifetime.Keys)
	}
	if len(upstream.Requests) != 3 {
		t.Fatalf("recent requests = %d, want 3", len(upstream.Requests))
	}
	if upstream.Requests[0].RequestID != "r1" || upstream.Requests[2].RequestID != "r3" {
		t.Fatalf("recent order = %v", upstream.Requests)
	}
	if len(upstream.Recent) != 3 {
		t.Fatalf("recent attempts = %d, want 3", len(upstream.Recent))
	}
}

func TestMetricsServerKeyUsageMergesShards(t *testing.T) {
	monitor := Monitor()
	for i := 0; i < 16; i++ {
		monitor.Record("/v1/chat/completions", 200, time.Millisecond, &RequestMeta{
			Model: "m", Tier: "free", ServerKeyID: "k", Channel: "anonymous",
			Usage: protocol.Usage{Input: 1, Output: 2, Total: 3},
		})
	}
	lifetime, window := monitor.ServerKeyUsage()
	if lifetime["k"].Requests != 16 || lifetime["k"].Input != 16 || lifetime["k"].Output != 32 {
		t.Fatalf("lifetime = %+v", lifetime["k"])
	}
	if window["k"].Requests != 16 || window["k"].Total != 48 {
		t.Fatalf("window = %+v", window["k"])
	}
}

func TestMetricsConcurrentRecordKeepsTotals(t *testing.T) {
	monitor := Monitor()
	const workers, perWorker = 8, 100
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				monitor.Record("/v1/chat/completions", 200, time.Millisecond, &RequestMeta{
					Model: "m", Tier: "free", Request: "r", Channel: "anonymous",
					Usage: protocol.Usage{Input: 1, Output: 1, Total: 2},
				})
				monitor.RecordAttempt(UpstreamAttempt{Tier: "free", Channel: "anonymous", Success: true})
			}
		}()
	}
	wg.Wait()
	snapshot := monitor.Snapshot()
	const want = workers * perWorker
	if snapshot.Lifetime.Total != want || snapshot.Window.Total != want {
		t.Fatalf("totals lifetime=%d window=%d, want %d", snapshot.Lifetime.Total, snapshot.Window.Total, want)
	}
	var seriesTotal uint64
	for _, entry := range snapshot.Series {
		seriesTotal += entry.Total
	}
	if seriesTotal != want {
		t.Fatalf("series total = %d, want %d", seriesTotal, want)
	}
	if snapshot.Usage.Lifetime.Requests != want || snapshot.Usage.Lifetime.Tokens.Total != want*2 {
		t.Fatalf("usage = %+v", snapshot.Usage.Lifetime)
	}
	if snapshot.Upstream.Lifetime.Total != want {
		t.Fatalf("attempts = %d, want %d", snapshot.Upstream.Lifetime.Total, want)
	}
}
