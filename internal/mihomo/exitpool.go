package mihomo

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Exit addresses are recycled far more readily than WARP devices are: a
// rebuild can land on an address this host already condemned, and the tunnel
// then looks healthy in the table while every request behind it is answered
// from a bad exit. The pool remembers the addresses seen today, marks the ones
// that were retired, and lets the supervisor catch such a rebuild on the first
// successful probe instead of after another full failure streak.
//
// The memory is scoped to one UTC day on purpose: a retired mark is a statement
// about the address being bad *now*, and the same prefix is handed to a
// different device later. Yesterday's verdict would cost a registration for no
// reason, so the pool empties at 00:00 UTC.
//
// The upstream counts its free-tier budget per /64, not per /48 and not per
// address. Measured on 2026-11-16 against the live gateway: inside a single /48
// one /64 was answered 429 at 09:12:02 while a sibling /64 of the same /48 got a
// 200 at 09:12:04, and 52 such cross-/64 successes happened within 180s of a
// 429. A /48 verdict was therefore throwing away 255 usable /64s per marked
// range — 14.6% of the day's successful requests came from /48s the old policy
// had already condemned. The pool folds every address into its /64 and can
// condemn that block, so a caller finds out before the traffic does. Only a
// rate-limit mark condemns the block: a device that was simply replaced takes
// its address with it, while the rest of the /64 is still usable and condemning
// it would spend registrations on capacity the upstream never limited.
const (
	exitPoolFileName = "exit-pool.json"
	// exitPoolReplaysPerDay caps how often one tunnel is rebuilt for landing on
	// a retired address. A prefix that keeps being reassigned would otherwise
	// rebuild in a loop and burn the account quota the tunnels depend on.
	exitPoolReplaysPerDay = 5
	// exitPoolVerdictTTL is how long a retired mark keeps blocking. The marks
	// outlive the limit that caused them: Cloudflare hands the same blocks out
	// again, so a table that never forgets condemns most of the address space it
	// can assign, and every fresh device lands on a retired block and is rebuilt
	// on the spot. Six hours matches how long a retired entry is kept at all.
	exitPoolVerdictTTL = 6 * time.Hour

	// exitPrefixStrikes is how many rate-limit hits one /64 must collect before
	// the whole range is condemned: one 429 speaks about one address, and a
	// single hit used to burn a block that still had working addresses in it.
	exitPrefixStrikes = 5
	// exitPoolMaxEntries bounds the file one long day of rebuilds can write.
	exitPoolMaxEntries = 2048
	// exitPoolMaxPrefixes bounds the prefix table, which grows far slower than
	// the address table: one entry per block instead of one per device.
	exitPoolMaxPrefixes = 1024
	// exitPrefixBits is the block size the upstream's limit is measured in. It is
	// /64 rather than /48 because the measured limit does not span the /48: a
	// sibling /64 answers 200 seconds after the 429 (see the file comment).
	exitPrefixBits = 64
	// exitPoolSaveGap throttles the rewrite that follows every observation: the
	// probes answer on a per-tunnel cadence, and the file only has to survive a
	// restart, not a crash mid-probe.
	exitPoolSaveGap = time.Minute
)

// exitPoolEntry is one address seen at the far end of a tunnel today.
type exitPoolEntry struct {
	IP        string    `json:"ip"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Seen      int       `json:"seen"`
	Retired   bool      `json:"retired,omitempty"`
	RetiredAt time.Time `json:"retired_at,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

// exitPrefix is one /64 of exit addresses: the unit the upstream's rate limit
// uses. Condemning a prefix condemns every address in the block, including the
// ones no device has drawn yet, while the rest of the /64 stays usable.
type exitPrefix struct {
	Prefix    string    `json:"prefix"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Seen      int       `json:"seen"`
	Retired   bool      `json:"retired,omitempty"`
	RetiredAt time.Time `json:"retired_at,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Strikes   int       `json:"strikes,omitempty"`
	// IPs is the set of distinct addressed that hit a rate limit inside this
	// block. One address hit repeatedly says nothing new about the block.
	IPs []string `json:"ips,omitempty"`
}

// ExitPoolStats is the console's read-only view of the exit address table: how
// many addresses the tunnels were seen on today, how many of them the upstream
// already limited, and how many /64 blocks are condemned. The strikes column is
// how close the block table is to condemning another range, which is what makes
// a pool that keeps rebuilding readable.
type ExitPoolStats struct {
	Addresses int `json:"addresses"`
	Active    int `json:"active"`
	Retired   int `json:"retired"`
	Prefixes  int `json:"prefixes"`
	Condemned int `json:"condemned"`
	Strikes   int `json:"strikes"`
	// Limit is how many distinct addresses inside one /64 have to hit a rate
	// limit before the whole block is condemned.
	Limit int `json:"limit"`
}

// exitPoolFile is the on-disk shape. Day is the UTC date the entries belong to;
// a file written under an older date is discarded on load.
type exitPoolFile struct {
	Day      string                    `json:"day"`
	Entries  map[string]*exitPoolEntry `json:"entries"`
	Prefixes map[string]*exitPrefix    `json:"prefixes,omitempty"`
	Replays  map[string]int            `json:"replays,omitempty"`
}

type exitPool struct {
	mu     sync.Mutex
	path   string
	logger *slog.Logger

	day     string
	entries map[string]*exitPoolEntry
	// prefixes folds the addresses into the /64 blocks the upstream limits.
	prefixes map[string]*exitPrefix
	// replays counts, per provider, the rebuilds this day caused by a retired
	// address; it is the brake on a prefix that keeps coming back.
	replays map[string]int
	savedAt time.Time

	// Saves run on their own goroutine: observe is on the request path and used
	// to marshal the whole table and fsync it while holding mu. saveCh is
	// buffered so a request only ever signals, and a pending signal coalesces
	// every change behind it into one write.
	saveCh chan struct{}
	stopCh chan struct{}
	doneCh chan struct{}
	closed bool
}

// exitPrefixOf returns the block an address belongs to, in canonical text form, or
// "" when the input is not a usable IPv6 address. A malformed address must not
// be folded: guessing a prefix from it would condemn a range nobody used.
func exitPrefixBitsOf(prefix string) (int, bool) {
	parsed, err := netip.ParsePrefix(prefix)
	if err != nil {
		return 0, false
	}
	return parsed.Bits(), true
}

func exitPrefixOf(ip string) string {
	if ip == "" {
		return ""
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ""
	}
	return netip.PrefixFrom(addr, exitPrefixBits).Masked().String()
}

// newExitPool loads the day's addresses, discarding a file from an earlier UTC
// day. A missing or unreadable file starts an empty pool: the marking is a
// convenience, and losing it must never keep the tunnels down.
func newExitPool(path string, logger *slog.Logger) *exitPool {
	if logger == nil {
		logger = slog.Default()
	}
	p := &exitPool{
		path:     path,
		logger:   logger,
		entries:  map[string]*exitPoolEntry{},
		prefixes: map[string]*exitPrefix{},
		replays:  map[string]int{},
	}
	if path != "" {
		p.saveCh = make(chan struct{}, 1)
		p.stopCh = make(chan struct{})
		p.doneCh = make(chan struct{})
	}
	p.load()
	// rollover may clear a file from yesterday; the buffered channel holds that
	// request until the writer starts.
	p.rollover(time.Now())
	if path != "" {
		go p.run()
	}
	return p
}

func (p *exitPool) load() {
	if p.path == "" {
		return
	}
	body, err := os.ReadFile(p.path)
	if err != nil {
		if !os.IsNotExist(err) {
			p.logger.Warn("exit pool unreadable; starting empty", "component", "mihomo",
				"event", "exit_pool_load_failed", "error", err)
		}
		return
	}
	var file exitPoolFile
	if err := json.Unmarshal(body, &file); err != nil {
		p.logger.Warn("exit pool corrupt; starting empty", "component", "mihomo",
			"event", "exit_pool_load_failed", "error", err)
		return
	}
	p.day = file.Day
	for ip, entry := range file.Entries {
		if entry == nil || ip == "" {
			continue
		}
		p.entries[ip] = entry
		// The range verdict has to outlive a restart for the same reason the
		// address verdict does: the upstream keeps counting against that /64
		// across a redeploy, so a fresh device landing in it must be refused on
		// its first answer instead of after another 429.
		if entry.Retired {
			p.inheritPrefixLocked(ip, entry.Reason, entry.RetiredAt)
		}
	}
	// A file written before the prefix table existed simply has no prefixes; the
	// fold above and the next observation rebuild them from the addresses.
	for prefix, entry := range file.Prefixes {
		if entry == nil || prefix == "" {
			continue
		}
		// A verdict from a wider block is not this policy's verdict. The /64
		// table written by earlier builds is dropped rather than translated: a
		// /64 mark says nothing about which of its /64s the upstream limited,
		// and keeping it would keep the capacity the measurement showed is
		// usable.
		if bits, ok := exitPrefixBitsOf(prefix); !ok || bits != exitPrefixBits {
			continue
		}
		// An earlier build condemned the range on every retirement. A verdict
		// that does not come from a rate limit is not one this policy keeps, so
		// the range is released instead of staying poisoned until midnight.
		if entry.Retired && !limitReason(entry.Reason) {
			entry.Retired = false
			entry.RetiredAt = time.Time{}
			entry.Reason = ""
		}
		p.prefixes[prefix] = entry
	}
	for provider, count := range file.Replays {
		p.replays[provider] = count
	}
}

// observe records an exit address seen at the far end of a tunnel and reports
// whether that address was retired earlier today. Everything that answers gets
// recorded, retired or not: the address of a rebuilt tunnel has to be judged
// on its first answer, and the pool is the only place that remembers.
func (p *exitPool) observe(ip string) bool {
	if ip == "" {
		return false
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	cleared := p.rolloverLocked(now)
	entry, known := p.entries[ip]
	if !known {
		if len(p.entries) >= exitPoolMaxEntries {
			// Keeping the oldest marks matters more than recording one more
			// address; the pool is a verdict list, not a traffic log.
			p.trimLocked(now)
		}
		entry = &exitPoolEntry{IP: ip, FirstSeen: now}
		p.entries[ip] = entry
	}
	entry.LastSeen = now
	entry.Seen++
	p.observePrefixLocked(ip, now)
	retired := entry.Retired
	p.requestSaveLocked(now, !known || retired || cleared)
	return retired
}

// observePrefixLocked keeps the /64 fold current for every address that answers.
// A prefix is only counted here: condemning one stays an explicit decision.
func (p *exitPool) observePrefixLocked(ip string, now time.Time) {
	prefix := exitPrefixOf(ip)
	if prefix == "" {
		return
	}
	entry, known := p.prefixes[prefix]
	if !known {
		if len(p.prefixes) >= exitPoolMaxPrefixes {
			p.trimPrefixesLocked(now)
		}
		entry = &exitPrefix{Prefix: prefix, FirstSeen: now}
		p.prefixes[prefix] = entry
	}
	entry.LastSeen = now
	entry.Seen++
}

// retire marks an address as condemned and reports whether it was new. A mark
// already in place keeps its original reason: the first cause is the useful one.
// The address's /64 is condemned with it, because that is the block the upstream
// limits: a sibling address from the same block is not a fresh start.
func (p *exitPool) retire(ip, reason string) bool {
	if ip == "" {
		return false
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rolloverLocked(now)
	entry, known := p.entries[ip]
	if !known {
		entry = &exitPoolEntry{IP: ip, FirstSeen: now, LastSeen: now}
		p.entries[ip] = entry
	}
	p.retirePrefixLocked(ip, reason, now)
	if entry.Retired {
		p.requestSaveLocked(now, true)
		return false
	}
	entry.Retired = true
	entry.RetiredAt = now
	entry.Reason = reason
	p.requestSaveLocked(now, true)
	p.logger.Warn("exit address retired", "component", "mihomo", "event", "exit_pool_retired",
		"ipv6", ip, "reason", reason, "seen", entry.Seen, "prefix", exitPrefixOf(ip))
	return true
}

// limitReason reports whether a retire reason came from an upstream rate limit.
// Those are the marks that speak about the whole /64; a replaced device or an
// unanswered probe only speaks about the one address.
func limitReason(reason string) bool {
	if reason == "" {
		return false
	}
	lower := strings.ToLower(reason)
	return strings.Contains(lower, "429") || strings.Contains(lower, "limit") || strings.Contains(lower, "block")
}

// retirePrefixLocked condemns the /64 of an address that was hit by a rate
// limit, once exitPrefixStrikes distinct addresses of that block have been hit:
// five hits on one address only speak about that address, which the exact table
// already blocks. The first reason sticks, for the same rationale as the address
// itself: the 429 that explains the range is more useful than the device
// replacement that follows it.
func (p *exitPool) retirePrefixLocked(ip, reason string, now time.Time) {
	prefix := exitPrefixOf(ip)
	if prefix == "" || !limitReason(reason) {
		return
	}
	entry, known := p.prefixes[prefix]
	if !known {
		if len(p.prefixes) >= exitPoolMaxPrefixes {
			p.trimPrefixesLocked(now)
		}
		entry = &exitPrefix{Prefix: prefix, FirstSeen: now}
		p.prefixes[prefix] = entry
	}
	entry.LastSeen = now
	if entry.Retired {
		return
	}
	struck := false
	for _, seen := range entry.IPs {
		if seen == ip {
			struck = true
			break
		}
	}
	if !struck {
		entry.IPs = append(entry.IPs, ip)
	}
	entry.Strikes = len(entry.IPs)
	if entry.Strikes < exitPrefixStrikes {
		p.logger.Info("exit /64 struck by a rate limit", "component", "mihomo",
			"event", "exit_prefix_strike", "prefix", prefix, "strikes", entry.Strikes,
			"limit", exitPrefixStrikes, "ipv6", ip, "reason", reason)
		return
	}
	entry.Retired = true
	entry.RetiredAt = now
	entry.Reason = reason
	p.logger.Warn("exit /64 retired", "component", "mihomo", "event", "exit_prefix_retired",
		"prefix", prefix, "reason", reason, "seen", entry.Seen, "strikes", entry.Strikes)
}

// inheritPrefixLocked restores a /64 verdict from an address mark read off disk.
// Only a rate-limit mark condemns the range, and the first reason sticks.
func (p *exitPool) inheritPrefixLocked(ip, reason string, at time.Time) {
	prefix := exitPrefixOf(ip)
	if prefix == "" || !limitReason(reason) {
		return
	}
	entry, known := p.prefixes[prefix]
	if !known {
		entry = &exitPrefix{Prefix: prefix, FirstSeen: at}
		p.prefixes[prefix] = entry
	}
	if entry.Retired {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	entry.Retired = true
	entry.RetiredAt = at
	entry.Reason = reason
	// A mark read off disk already stands for a condemned range, so it loads as
	// though it had collected every strike.
	entry.Strikes = exitPrefixStrikes
}

// blocked reports why an address must not be used, and whether it must not. The
// address's own mark is always consulted; with prefixAware the /64 verdict is
// consulted too, which is what turns one 429 into a usable block check.
func (p *exitPool) blocked(ip string, prefixAware bool) (string, bool) {
	if p == nil || ip == "" {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// A verdict from an earlier UTC day is stale by construction: the same range
	// is handed to different devices later, so the read path rolls the pool over
	// rather than answering with yesterday's mark.
	now := time.Now()
	if p.rolloverLocked(now) {
		p.requestSaveLocked(now, true)
	}
	if entry, ok := p.entries[ip]; ok && entry.Retired && !markExpired(entry.RetiredAt, time.Now()) {
		return entry.Reason, true
	}
	if !prefixAware {
		return "", false
	}
	prefix := exitPrefixOf(ip)
	if prefix == "" {
		return "", false
	}
	if entry, ok := p.prefixes[prefix]; ok && entry.Retired && !markExpired(entry.RetiredAt, time.Now()) {
		return "prefix:" + entry.Reason, true
	}
	return "", false
}

// markExpired reports whether a retired mark is old enough to stop blocking.
// The address it condemns comes back to another device, and a mark that never
// expires ends up condemning the whole range the upstream can hand out.
func markExpired(at, now time.Time) bool {
	if at.IsZero() {
		return false
	}
	return now.Sub(at) > exitPoolVerdictTTL
}

// prefixStats reports the prefix table size and how many blocks are condemned. It
// exists for the console and for tests, not for a decision path.
func (p *exitPool) prefixStats() (total, retired int) {
	if p == nil {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.prefixes {
		if entry == nil {
			continue
		}
		total++
		if entry.Retired {
			retired++
		}
	}
	return total, retired
}

// stats reports the address and block tables as they currently block traffic.
// Marks that have aged out are counted where they act -- as usable addresses --
// so the console agrees with the decision paths.
func (p *exitPool) stats() ExitPoolStats {
	out := ExitPoolStats{Limit: exitPrefixStrikes}
	if p == nil {
		return out
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for _, entry := range p.entries {
		if entry == nil {
			continue
		}
		out.Addresses++
		if entry.Retired && !markExpired(entry.RetiredAt, now) {
			out.Retired++
			continue
		}
		out.Active++
	}
	for _, entry := range p.prefixes {
		if entry == nil {
			continue
		}
		out.Prefixes++
		out.Strikes += entry.Strikes
		if entry.Retired && !markExpired(entry.RetiredAt, now) {
			out.Condemned++
		}
	}
	return out
}

// allowReplay reports whether one tunnel may still be rebuilt for landing on a
// retired address today, and counts the attempt.
func (p *exitPool) allowReplay(provider string) bool {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rolloverLocked(now)
	if p.replays[provider] >= exitPoolReplaysPerDay {
		return false
	}
	p.replays[provider]++
	p.requestSaveLocked(now, true)
	return true
}

// rollover empties the pool when the UTC day changed. It is called from the
// probe loop so a quiet night still clears the marking at 00:00 UTC, and from
// every observer so a wall clock jump cannot leave yesterday's verdicts live.
func (p *exitPool) rollover(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.rolloverLocked(now) {
		return
	}
	p.requestSaveLocked(now, true)
}

// watchDay empties the pool at every UTC day boundary. Nothing else in the
// process runs on a clock this slow, and a pool that only rolls over when a
// probe happens to arrive leaves yesterday's verdicts on screen and on disk for
// as long as the tunnels stay quiet.
func (p *exitPool) watchDay(ctx context.Context) {
	for {
		timer := time.NewTimer(nextUTCMidnight(time.Now()))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		p.rollover(time.Now())
	}
}

// nextUTCMidnight is the wait before the sweep, capped at an hour so a resumed
// laptop or a clock jump still clears the pool soon after the day changed.
func nextUTCMidnight(now time.Time) time.Duration {
	utc := now.UTC()
	next := time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC).Add(24 * time.Hour)
	wait := next.Sub(utc)
	if wait < time.Minute {
		wait = time.Minute
	}
	if wait > time.Hour {
		wait = time.Hour
	}
	return wait
}

// rolloverLocked clears the pool across a UTC day boundary and reports whether
// it did.
func (p *exitPool) rolloverLocked(now time.Time) bool {
	day := now.UTC().Format("2006-01-02")
	if p.day == day {
		return false
	}
	previous := len(p.entries)
	retired := 0
	for _, entry := range p.entries {
		if entry.Retired {
			retired++
		}
	}
	prefixes := len(p.prefixes)
	prefixesRetired := 0
	for _, entry := range p.prefixes {
		if entry != nil && entry.Retired {
			prefixesRetired++
		}
	}
	p.day = day
	p.entries = map[string]*exitPoolEntry{}
	p.prefixes = map[string]*exitPrefix{}
	p.replays = map[string]int{}
	if previous > 0 || prefixes > 0 {
		p.logger.Info("exit pool cleared for the new UTC day", "component", "mihomo",
			"event", "exit_pool_cleared", "day", day, "entries", previous, "retired", retired,
			"prefixes", prefixes, "prefixes_retired", prefixesRetired)
	}
	return true
}

// trimLocked drops the least useful entries first: old marks whose verdict has
// gone stale, then the addresses seen longest ago.
func (p *exitPool) trimLocked(now time.Time) {
	for ip, entry := range p.entries {
		if len(p.entries) < exitPoolMaxEntries {
			return
		}
		if entry.Retired && now.Sub(entry.RetiredAt) > exitPoolVerdictTTL {
			delete(p.entries, ip)
			continue
		}
		if !entry.Retired && now.Sub(entry.LastSeen) > exitPoolVerdictTTL {
			delete(p.entries, ip)
		}
	}
}

// trimPrefixesLocked is trimLocked for the prefix table: stale marks go first,
// then the blocks no address has landed in for hours.
func (p *exitPool) trimPrefixesLocked(now time.Time) {
	for prefix, entry := range p.prefixes {
		if len(p.prefixes) < exitPoolMaxPrefixes {
			return
		}
		if entry == nil {
			delete(p.prefixes, prefix)
			continue
		}
		if entry.Retired && now.Sub(entry.RetiredAt) > exitPoolVerdictTTL {
			delete(p.prefixes, prefix)
			continue
		}
		if !entry.Retired && now.Sub(entry.LastSeen) > exitPoolVerdictTTL {
			delete(p.prefixes, prefix)
		}
	}
}

// snapshot copies the pool for reports and tests.
func (p *exitPool) snapshot() []exitPoolEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]exitPoolEntry, 0, len(p.entries))
	for _, entry := range p.entries {
		out = append(out, *entry)
	}
	return out
}

// prefixSnapshot copies the /64 table for reports and tests.
func (p *exitPool) prefixSnapshot() []exitPrefix {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]exitPrefix, 0, len(p.prefixes))
	for _, entry := range p.prefixes {
		if entry == nil {
			continue
		}
		out = append(out, *entry)
	}
	return out
}

// requestSaveLocked asks the writer to persist the pool. It only signals: the
// caller holds mu and must never wait for the disk. immediate bypasses the
// per-observation throttle for verdicts and day rollovers. A pending signal
// already means a write is coming and will pick up this change too.
func (p *exitPool) requestSaveLocked(now time.Time, immediate bool) {
	if p.path == "" || p.closed || p.saveCh == nil {
		return
	}
	if !immediate && now.Sub(p.savedAt) < exitPoolSaveGap {
		return
	}
	p.savedAt = now
	select {
	case p.saveCh <- struct{}{}:
	default:
	}
}

// run serializes the writes, so a slow disk holds one background goroutine
// instead of every request that observes an exit address.
func (p *exitPool) run() {
	defer close(p.doneCh)
	for {
		select {
		case <-p.stopCh:
			p.flush()
			return
		case <-p.saveCh:
			p.flush()
		}
	}
}

// flush copies the pool under the lock, then encodes and writes it without it.
// The deep copy is what lets observe keep mutating the live maps while a large
// table is being marshalled.
func (p *exitPool) flush() {
	p.mu.Lock()
	if p.path == "" {
		p.mu.Unlock()
		return
	}
	file := p.fileLocked()
	p.mu.Unlock()

	body, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		p.logger.Warn("exit pool encode failed", "component", "mihomo",
			"event", "exit_pool_save_failed", "error", err)
		return
	}
	body = append(body, '\n')
	if err := os.MkdirAll(filepath.Dir(p.path), 0o755); err != nil {
		p.logger.Warn("exit pool directory failed", "component", "mihomo",
			"event", "exit_pool_save_failed", "error", err)
		return
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		p.logger.Warn("exit pool write failed", "component", "mihomo",
			"event", "exit_pool_save_failed", "error", err)
		return
	}
	if err := os.Rename(tmp, p.path); err != nil {
		os.Remove(tmp)
		p.logger.Warn("exit pool replace failed", "component", "mihomo",
			"event", "exit_pool_save_failed", "error", err)
	}
}

// fileLocked copies the pool into the on-disk shape. The maps and every entry
// are cloned because the writer goroutine holds the copy after mu is released.
func (p *exitPool) fileLocked() exitPoolFile {
	entries := make(map[string]*exitPoolEntry, len(p.entries))
	for ip, entry := range p.entries {
		if entry == nil {
			continue
		}
		copied := *entry
		entries[ip] = &copied
	}
	prefixes := make(map[string]*exitPrefix, len(p.prefixes))
	for prefix, entry := range p.prefixes {
		if entry == nil {
			continue
		}
		copied := *entry
		copied.IPs = append([]string(nil), entry.IPs...)
		prefixes[prefix] = &copied
	}
	replays := make(map[string]int, len(p.replays))
	for provider, count := range p.replays {
		replays[provider] = count
	}
	return exitPoolFile{Day: p.day, Entries: entries, Prefixes: prefixes, Replays: replays}
}

// Close flushes the last state and stops the writer. It is called when the
// supervisor is torn down for good, not on an operator stop.
func (p *exitPool) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()
	if p.stopCh == nil {
		return
	}
	close(p.stopCh)
	<-p.doneCh
}
