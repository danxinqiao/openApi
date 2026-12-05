package mihomo

import (
	"bytes"
	"strings"
	"testing"
)

const testProviderBody = `port: 7890
proxies:
- name: "alpha"
  type: ss
  server: 1.2.3.4
  port: 443
- name: "broken"
  type: ss
  server: 1.2.3.4
- name: "alpha"
  type: ss
  server: 5.6.7.8
  port: 443
- name: "gamma"
  type: ss
  server: 5.6.7.8
  port: 8443
proxy-groups:
- name: front
  type: select
  proxies:
  - alpha
rules:
- MATCH,front
`

func TestCleanProxiesSanitizesAndCaps(t *testing.T) {
	body, kept, dropped, truncated, err := CleanProxies([]byte(testProviderBody), 1)
	if err != nil {
		t.Fatalf("CleanProxies: %v", err)
	}
	if kept != 1 {
		t.Fatalf("kept = %d, want 1", kept)
	}
	if dropped != 2 {
		t.Fatalf("dropped = %d, want 2 (one invalid, one duplicate)", dropped)
	}
	if truncated != 1 {
		t.Fatalf("truncated = %d, want 1", truncated)
	}
	out := string(body)
	if !strings.Contains(out, `name: "alpha"`) {
		t.Fatalf("output lost the first usable proxy:\n%s", out)
	}
	if strings.Contains(out, `name: "gamma"`) {
		t.Fatalf("output kept a proxy beyond the cap:\n%s", out)
	}
	if !strings.Contains(out, "proxy-groups:") || !strings.Contains(out, "rules:") {
		t.Fatalf("output lost the lines outside the proxies block:\n%s", out)
	}
}

func TestCleanProxiesReturnsOriginalWhenNothingChanges(t *testing.T) {
	body := []byte("proxies:\n- name: a\n  type: ss\n  server: 1.2.3.4\n  port: 443\n")
	out, kept, dropped, truncated, err := CleanProxies(body, 10)
	if err != nil {
		t.Fatalf("CleanProxies: %v", err)
	}
	if kept != 1 || dropped != 0 || truncated != 0 {
		t.Fatalf("kept/dropped/truncated = %d/%d/%d, want 1/0/0", kept, dropped, truncated)
	}
	if len(out) != len(body) || &out[0] != &body[0] {
		t.Fatal("CleanProxies copied a body it did not change")
	}
}

func TestCleanProxiesWithoutProxiesBlock(t *testing.T) {
	body := []byte("rules:\n- MATCH,DIRECT\n")
	out, kept, dropped, truncated, err := CleanProxies(body, 10)
	if err != nil {
		t.Fatalf("CleanProxies: %v", err)
	}
	if kept != 0 || dropped != 0 || truncated != 0 {
		t.Fatalf("kept/dropped/truncated = %d/%d/%d, want 0/0/0", kept, dropped, truncated)
	}
	if !bytes.Equal(out, body) {
		t.Fatal("CleanProxies changed a body without a proxies block")
	}
}

func TestCleanProxiesRejectsBodyWithOnlyInvalidEntries(t *testing.T) {
	body := []byte("proxies:\n- name: a\n  type: ss\n")
	_, _, _, _, err := CleanProxies(body, 10)
	if err == nil {
		t.Fatal("CleanProxies accepted a body whose every entry is unusable")
	}
}

func TestHasClashProvider(t *testing.T) {
	if !hasClashProvider([]byte("mixed-port: 7890\nproxies:\n- name: a\n")) {
		t.Fatal("proxies: block was not recognised")
	}
	if !hasClashProvider([]byte("proxy-providers:\n  remote:\n    url: x\n")) {
		t.Fatal("proxy-providers: block was not recognised")
	}
	if hasClashProvider([]byte("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:443#node\n")) {
		t.Fatal("a share-link list was mistaken for a Clash provider")
	}
	if hasClashProvider([]byte("")) {
		t.Fatal("an empty body was mistaken for a Clash provider")
	}
}
