package mihomo

import (
	"reflect"
	"testing"
)

func TestShardNodesPartitionsEveryNodeOnce(t *testing.T) {
	nodes := []string{"us-1", "us-2", "jp-1", "sg-1", "de-1"}
	plan := []Placement{
		{Filter: `us`},
		{Filter: `jp`},
		{Exclude: `us`},
	}
	for i := range plan {
		plan[i].compile()
	}

	shards := ShardNodes(nodes, plan)
	if len(shards) != len(plan) {
		t.Fatalf("ShardNodes returned %d shards, want %d", len(shards), len(plan))
	}
	seen := make(map[string]int, len(nodes))
	for _, shard := range shards {
		for _, name := range shard {
			seen[name]++
		}
	}
	for _, name := range nodes {
		if seen[name] != 1 {
			t.Fatalf("node %q assigned %d times, want exactly once", name, seen[name])
		}
	}
	for slot := range plan {
		if got, want := ShardNodesFor(nodes, plan, slot), shards[slot]; !reflect.DeepEqual(got, want) {
			t.Fatalf("slot %d: ShardNodesFor = %v, ShardNodes = %v", slot, got, want)
		}
	}
}

func TestShardNodesStableAcrossRefreshes(t *testing.T) {
	nodes := []string{"us-1", "us-2", "us-3", "jp-1", "jp-2", "sg-1", "de-1", "fr-1"}
	plan := []Placement{{Filter: `us|jp`}, {Filter: `jp|sg`}, {Filter: `de|fr`}}
	for i := range plan {
		plan[i].compile()
	}
	first := ShardNodes(nodes, plan)
	second := ShardNodes(nodes, plan)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("sharding is not stable:\n first: %v\nsecond: %v", first, second)
	}
}

func TestPlacementCompilesSelectorOnce(t *testing.T) {
	placement := Placement{Filter: `(?i)(us|jp)`}
	placement.compile()
	if placement.filterRE == nil {
		t.Fatal("filter regexp was not compiled")
	}
	if !placementSelectsName(placement, "US-1") || !placementSelectsName(placement, "JP-2") {
		t.Fatal("compiled filter did not match expected names")
	}
	if placementSelectsName(placement, "SG-1") {
		t.Fatal("compiled filter matched an unrelated name")
	}

	excluded := Placement{Exclude: `(?i)(us)`}
	excluded.compile()
	if excluded.excludeRE == nil {
		t.Fatal("exclude regexp was not compiled")
	}
	if placementSelectsName(excluded, "US-1") {
		t.Fatal("excluded name still selected")
	}
	if !placementSelectsName(excluded, "JP-1") {
		t.Fatal("non-excluded name was dropped")
	}
}

func TestAllocateFrontsCompilesSelectors(t *testing.T) {
	nodes := []string{"US-1", "US-2", "US-3", "US-4", "US-5", "JP-1", "JP-2", "SG-1", "unknown-node"}
	plan := AllocateFronts(nodes, 4)
	if len(plan) == 0 {
		t.Fatal("AllocateFronts returned no placement")
	}
	for i, placement := range plan {
		if placement.Filter != "" && placement.filterRE == nil {
			t.Errorf("placement %d has filter %q but no compiled regexp", i, placement.Filter)
		}
		if placement.Exclude != "" && placement.excludeRE == nil {
			t.Errorf("placement %d has exclude %q but no compiled regexp", i, placement.Exclude)
		}
	}
}
