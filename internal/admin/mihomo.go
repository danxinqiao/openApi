package admin

import (
	"strings"

	"opencode2api/internal/config"
)

// MihomoView is the tunnel block as GET /api/config returns it.
//
// The UI only writes the visible controls (enabled, tunnels, the subscription
// link, the hand-written front nodes and the chain); the rest are derived by
// the gateway or installed by the bootstrap. They are returned read-only so a
// deployment can be diagnosed without reading files. The subscription link is
// returned verbatim because an empty value is meaningful here (it means
// "register WARP locally"), and masking it would silently clear it on save.
type MihomoView struct {
	Enabled         bool   `json:"enabled"`
	Tunnels         int    `json:"tunnels"`
	SubscriptionURL string `json:"subscription_url,omitempty"`
	Controller      string `json:"controller,omitempty"`
	DataDir         string `json:"data_dir,omitempty"`
	Binary          string `json:"binary,omitempty"`
	RotateOn429     bool   `json:"rotate_on_429"`
	RotateOnBlock   bool   `json:"rotate_on_block"`
	// ChainEnabled and ChainSubscriptionURL round-trip the first hop: every
	// front node is dialled through it.
	ChainEnabled         bool   `json:"chain_enabled"`
	ChainSubscriptionURL string `json:"chain_subscription_url,omitempty"`
	// FrontProxies and ChainProxies round-trip the hand-written nodes, one URL
	// per entry. They are returned verbatim like the subscription link, because
	// an empty list is meaningful and masking would silently clear it.
	FrontProxies []string `json:"front_proxies,omitempty"`
	ChainProxies []string `json:"chain_proxies,omitempty"`
	// Ready reports whether tunnels are switched on for this runtime.
	Ready bool `json:"ready"`
}

// mihomoView renders the tunnel block. Nothing secret lives in it: the
// controller is loopback and the subscription link is the operator's own.
func mihomoView(cfg config.MihomoConfig) MihomoView {
	return MihomoView{
		Enabled:              cfg.Enabled,
		Tunnels:              cfg.TunnelCount(),
		SubscriptionURL:      cfg.SubscriptionURL,
		Controller:           cfg.Controller,
		DataDir:              cfg.DataDir,
		Binary:               cfg.Binary,
		RotateOn429:          cfg.RotateOn429Enabled(),
		RotateOnBlock:        cfg.RotateOnBlockEnabled(),
		ChainEnabled:         cfg.Chain.EnabledAndLinked(),
		ChainSubscriptionURL: cfg.ChainSubscription(),
		ChainProxies:         cfg.ChainProxyLinks(),
		FrontProxies:         cfg.FrontProxyLinks(),
		Ready:                cfg.Enabled,
	}
}

// mihomoFrom merges the tunnel block a save submits over the running one. The
// form only carries the visible controls; every other field (the installed
// binary path, the derived data dir and controller, the controller secret) has
// to survive a save or the next tunnel start fails with "binary not found".
func mihomoFrom(current config.MihomoConfig, update config.MihomoConfig) config.MihomoConfig {
	merged := current
	merged.Enabled = update.Enabled
	if update.Tunnels > 0 {
		merged.Tunnels = update.Tunnels
	}
	merged.SubscriptionURL = strings.TrimSpace(update.SubscriptionURL)
	// A nil list means the client did not send the field (an older console); an
	// empty list is the operator clearing it, which has to stick.
	if update.Proxies != nil {
		merged.Proxies = update.Proxies
	}
	// The legacy mirror repeats the pool address; leaving the old value there
	// made a subscription save look like a structural change.
	if merged.SubscriptionURL != current.SubscriptionURL && merged.Subscription != nil {
		mirror := *merged.Subscription
		mirror.URL = merged.SubscriptionURL
		merged.Subscription = &mirror
	}
	chain := config.MihomoChain{}
	if current.Chain != nil {
		chain = *current.Chain
	}
	if update.Chain != nil {
		chain.Enabled = update.Chain.Enabled
		chain.SubscriptionURL = strings.TrimSpace(update.Chain.SubscriptionURL)
		chain.Proxies = update.Chain.Proxies
	} else if current.Chain == nil {
		chain.Enabled = false
	}
	if chain.Enabled || chain.SubscriptionURL != "" || len(chain.Proxies) > 0 || current.Chain != nil {
		merged.Chain = &chain
	} else {
		merged.Chain = nil
	}
	return merged
}
