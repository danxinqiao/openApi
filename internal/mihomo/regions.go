package mihomo

import (
	"regexp"
	"sort"
	"strings"
	"time"
)

// Front nodes are grouped by region so tunnels spread across countries instead
// of all landing on whichever node answers a latency probe first. A tunnel
// keeps dialing its own region group; changing the address the upstream sees is
// done by re-registering that tunnel's WARP device, which yields a new IPv6
// inside the same region.
const (
	// MajorRegionNodes is the size a region needs to keep its own tunnel
	// bucket. A region with fewer nodes would spend a whole tunnel on a handful
	// of nodes, so those small regions merge into one mixed bucket that any of
	// their nodes can serve.
	MajorRegionNodes = 5
	// MixedRegion is the bucket the small regions merge into.
	MixedRegion = "MIX"
	// UnknownRegion collects nodes whose name carries no recognisable country.
	UnknownRegion = "XX"
)

// Region is one country bucket of front nodes.
type Region struct {
	Code  string `json:"code"`
	Emoji string `json:"emoji,omitempty"`
}

// Label is what the UI shows: the flag plus the ISO code, so it reads the same
// in every language.
func (r Region) Label() string {
	switch r.Code {
	case "", UnknownRegion:
		return "🌐 " + UnknownRegion
	case MixedRegion:
		return "🌐 " + MixedRegion
	}
	if r.Emoji == "" {
		return r.Code
	}
	return r.Emoji + " " + r.Code
}

// regionSource lists the country buckets and the words that identify them in a
// node name. Subscription labels are unreliable about where a node actually
// exits, but they are the only per-node signal available before a tunnel runs,
// so they decide the grouping and the observed egress colo stays authoritative
// afterwards.
var regionSource = []struct {
	Code    string
	Aliases []string
}{
	{"US", []string{"美国", "洛杉矶", "圣何塞", "西雅图", "芝加哥", "达拉斯", "纽约", "迈阿密", "硅谷", "凤凰城", "united states", "america", "los angeles", "san jose", "seattle", "chicago", "dallas", "new york", "miami", "silicon valley"}},
	{"JP", []string{"日本", "东京", "大阪", "japan", "tokyo", "osaka"}},
	{"SG", []string{"新加坡", "singapore"}},
	{"HK", []string{"香港", "hong kong", "hongkong"}},
	{"TW", []string{"台湾", "台北", "taiwan", "taipei"}},
	{"KR", []string{"韩国", "首尔", "korea", "seoul"}},
	{"DE", []string{"德国", "法兰克福", "柏林", "germany", "frankfurt", "berlin"}},
	{"NL", []string{"荷兰", "阿姆斯特丹", "netherlands", "amsterdam"}},
	{"FR", []string{"法国", "巴黎", "france", "paris"}},
	{"GB", []string{"英国", "伦敦", "united kingdom", "england", "london"}},
	{"RU", []string{"俄罗斯", "莫斯科", "russia", "moscow"}},
	{"IN", []string{"印度", "孟买", "india", "mumbai"}},
	{"TR", []string{"土耳其", "伊斯坦布尔", "turkey", "istanbul"}},
	{"VN", []string{"越南", "vietnam"}},
	{"TH", []string{"泰国", "曼谷", "thailand", "bangkok"}},
	{"MY", []string{"马来西亚", "吉隆坡", "malaysia", "kuala lumpur"}},
	{"ID", []string{"印度尼西亚", "印尼", "雅加达", "indonesia", "jakarta"}},
	{"PH", []string{"菲律宾", "马尼拉", "philippines", "manila"}},
	{"BR", []string{"巴西", "圣保罗", "brazil", "sao paulo"}},
	{"AR", []string{"阿根廷", "argentina", "buenos aires"}},
	{"CA", []string{"加拿大", "多伦多", "canada", "toronto", "montreal"}},
	{"AU", []string{"澳大利亚", "澳洲", "悉尼", "australia", "sydney"}},
	{"IT", []string{"意大利", "米兰", "italy", "milan"}},
	{"ES", []string{"西班牙", "马德里", "spain", "madrid"}},
	{"PL", []string{"波兰", "华沙", "poland", "warsaw"}},
	{"SE", []string{"瑞典", "斯德哥尔摩", "sweden", "stockholm"}},
	{"CH", []string{"瑞士", "苏黎世", "switzerland", "zurich"}},
	{"FI", []string{"芬兰", "赫尔辛基", "finland", "helsinki"}},
	{"NO", []string{"挪威", "oslo", "norway"}},
	{"DK", []string{"丹麦", "哥本哈根", "denmark", "copenhagen"}},
	{"IE", []string{"爱尔兰", "都柏林", "ireland", "dublin"}},
	{"RO", []string{"罗马尼亚", "romania", "bucharest"}},
	{"UA", []string{"乌克兰", "ukraine", "kyiv", "kiev"}},
	{"AE", []string{"阿联酋", "迪拜", "emirates", "dubai"}},
	{"IL", []string{"以色列", "israel", "tel aviv"}},
	{"ZA", []string{"南非", "south africa", "johannesburg"}},
	{"EG", []string{"埃及", "egypt", "cairo"}},
	{"CZ", []string{"捷克", "布拉格", "czech", "prague"}},
	{"AT", []string{"奥地利", "维也纳", "austria", "vienna"}},
	{"BE", []string{"比利时", "brussels", "belgium"}},
	{"PT", []string{"葡萄牙", "lisbon", "portugal"}},
	{"MX", []string{"墨西哥", "mexico"}},
	{"CL", []string{"智利", "chile", "santiago"}},
	{"KZ", []string{"哈萨克斯坦", "kazakhstan", "almaty"}},
	{"IR", []string{"伊朗", "iran", "tehran"}},
	{"PK", []string{"巴基斯坦", "pakistan", "karachi"}},
	{"BD", []string{"孟加拉", "bangladesh", "dhaka"}},
	{"LK", []string{"斯里兰卡", "sri lanka", "colombo"}},
	{"MO", []string{"澳门", "macau", "macao"}},
	{"NZ", []string{"新西兰", "new zealand", "auckland"}},
}

// aliasEntry pairs a lower-cased alias with the region it selects.
type aliasEntry struct {
	alias string
	code  string
}

// aliasIndex is regionSource flattened and sorted longest-first, so a longer
// name wins over a shorter one it contains: "印度尼西亚" must bucket to ID
// rather than IN, "nigeria" is not "niger".
var aliasIndex = buildAliasIndex()

func buildAliasIndex() []aliasEntry {
	entries := make([]aliasEntry, 0, 128)
	for _, source := range regionSource {
		for _, alias := range source.Aliases {
			entries = append(entries, aliasEntry{alias: strings.ToLower(alias), code: source.Code})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if len(entries[i].alias) != len(entries[j].alias) {
			return len(entries[i].alias) > len(entries[j].alias)
		}
		return entries[i].code < entries[j].code
	})
	return entries
}

var (
	// flagPattern finds a pair of regional indicator runes (a flag emoji).
	flagPattern = regexp.MustCompile(`[\x{1F1E6}-\x{1F1FF}]{2}`)
	// codePattern finds an upper-case two-letter token such as "US" in
	// "US-45.86.51.18-0139". Lower case is left alone so ordinary words such as
	// "in" or "at" cannot pick a country.
	codePattern = regexp.MustCompile(`(?:^|[^A-Za-z])([A-Z]{2})(?:[^A-Za-z]|$)`)
	// unknownFilter selects the names no country bucket claimed.
	unknownFilter = regexp.MustCompile(`(?i)(其他|其它|未知|unknown|other|剩余)`)
	knownCodes    = buildKnownCodes()
)

func buildKnownCodes() map[string]string {
	codes := make(map[string]string, len(regionSource))
	for _, source := range regionSource {
		codes[source.Code] = source.Code
	}
	return codes
}

// flagEmoji renders a code as its flag emoji, empty when the code is not two
// ASCII letters.
func flagEmoji(code string) string {
	if len(code) != 2 {
		return ""
	}
	var b strings.Builder
	for _, r := range code {
		if r < 'A' || r > 'Z' {
			return ""
		}
		b.WriteRune(0x1F1E6 + (r - 'A'))
	}
	return b.String()
}

func newRegion(code string) Region {
	if code == "" {
		code = UnknownRegion
	}
	return Region{Code: code, Emoji: flagEmoji(code)}
}

// RegionOf buckets a node name. A flag emoji is the strongest signal, then a
// country name or city, then an upper-case two-letter token.
func RegionOf(name string) Region {
	if code := regionFromFlag(name); code != "" {
		return newRegion(code)
	}
	lowered := strings.ToLower(name)
	for _, item := range aliasIndex {
		if strings.Contains(lowered, item.alias) {
			return newRegion(item.code)
		}
	}
	for _, match := range codePattern.FindAllStringSubmatch(name, -1) {
		if code, ok := knownCodes[match[1]]; ok {
			return newRegion(code)
		}
	}
	return newRegion(UnknownRegion)
}

func regionFromFlag(name string) string {
	match := flagPattern.FindString(name)
	if match == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range match {
		b.WriteRune('A' + (r - 0x1F1E6))
	}
	code := b.String()
	if _, ok := knownCodes[code]; !ok {
		return ""
	}
	return code
}

// NodesInRegion keeps the members that bucket to region. A mixed or unknown
// region keeps every member: those buckets are defined by negation, so a
// secondary filter would drop the nodes the bucket was built to hold.
func NodesInRegion(members []string, region Region) []string {
	if region.Code == "" || region.Code == MixedRegion || region.Code == UnknownRegion {
		return members
	}
	out := make([]string, 0, len(members))
	for _, name := range members {
		if RegionOf(name).Code == region.Code {
			out = append(out, name)
		}
	}
	return out
}

// RegionFilter is the regex mihomo uses to keep only that region's nodes in a
// front group. It is built from the same signals RegionOf reads, so a node that
// buckets to a region here is also selectable by that region's filter.
func RegionFilter(region Region) string {
	if region.Code == "" || region.Code == UnknownRegion {
		return unknownFilter.String()
	}
	parts := make([]string, 0, 8)
	if region.Emoji != "" {
		parts = append(parts, region.Emoji)
	}
	for _, source := range regionSource {
		if source.Code != region.Code {
			continue
		}
		for _, alias := range source.Aliases {
			parts = append(parts, regexp.QuoteMeta(alias))
		}
	}
	parts = append(parts, `\b`+region.Code+`\b`)
	return "(?i)(" + strings.Join(parts, "|") + ")"
}

// GroupFronts counts nodes per region, largest first. A region is flagged major
// only when it keeps a bucket of its own with the given tunnel count; regions
// whose nodes ride the mixed bucket are listed for their counts but not marked,
// because their tunnels are counted on that bucket.
func GroupFronts(nodes []string, tunnelCount int) []RegionStat {
	counts := make(map[string]int)
	order := make([]string, 0, 8)
	for _, name := range nodes {
		region := RegionOf(name)
		if _, ok := counts[region.Code]; !ok {
			order = append(order, region.Code)
		}
		counts[region.Code]++
	}
	own := make(map[string]bool)
	for _, bucket := range buildBuckets(nodes, tunnelCount) {
		if bucket.code != MixedRegion {
			own[bucket.code] = true
		}
	}
	stats := make([]RegionStat, 0, len(order))
	for _, code := range order {
		region := newRegion(code)
		stats = append(stats, RegionStat{
			Code:  region.Code,
			Label: region.Label(),
			Nodes: counts[code],
			Major: own[code],
		})
	}
	sortRegions(stats)
	return stats
}

func sortRegions(stats []RegionStat) {
	sort.SliceStable(stats, func(i, j int) bool {
		if stats[i].Nodes != stats[j].Nodes {
			return stats[i].Nodes > stats[j].Nodes
		}
		return stats[i].Code < stats[j].Code
	})
}

// RegionStat is one region's node and tunnel counts for the operator view.
type RegionStat struct {
	Code    string `json:"code"`
	Label   string `json:"label"`
	Nodes   int    `json:"nodes"`
	Alive   int    `json:"alive"`
	Tunnels int    `json:"tunnels"`
	// Major is true when the region keeps its own tunnel bucket. A small region
	// is still listed for its node counts but its tunnels are counted on the
	// mixed bucket instead.
	Major bool `json:"major"`
	// Members is how many small regions the mixed bucket merged, zero elsewhere.
	Members int `json:"members,omitempty"`
}

// Placement is one tunnel's slice of the front pool: which region bucket it
// dials through, the filter that selects that bucket's nodes, and how many nodes
// the bucket holds.
type Placement struct {
	Region Region
	Filter string
	// Exclude is set for the unknown bucket only: it lists every region the
	// pool claims, so the group collects exactly the nodes nothing else
	// selected. A positive Filter cannot express "no country".
	Exclude string
	Nodes   int

	// filterRE and excludeRE are compiled once when the placement is built.
	// Sharding walks every node against every placement, so compiling inside
	// that loop turned a refresh into one regexp compile per node per tunnel.
	filterRE  *regexp.Regexp
	excludeRE *regexp.Regexp
}

// compile precompiles the placement's selector. An invalid pattern stays nil,
// which both callers treat as "matches everything" so a config this code cannot
// read never drops a node.
func (p *Placement) compile() {
	if p.Exclude != "" {
		if p.excludeRE == nil {
			p.excludeRE, _ = regexp.Compile(p.Exclude)
		}
		return
	}
	if p.Filter != "" && p.filterRE == nil {
		p.filterRE, _ = regexp.Compile(p.Filter)
	}
}

// frontBucket is one allocation bucket: a single region or the mixed bucket the
// small regions merge into.
type frontBucket struct {
	code    string
	nodes   int
	filter  string
	exclude string
	members int
}

// unclaimedFilter excludes every region the pool has a bucket for, so a group
// using it as exclude-filter collects the nodes no country bucket claimed.
func unclaimedFilter(order []string) string {
	filters := make([]string, 0, len(order))
	for _, code := range order {
		if code == UnknownRegion {
			continue
		}
		filters = append(filters, RegionFilter(newRegion(code)))
	}
	if len(filters) == 0 {
		// Nothing else is claimed, so nothing has to be excluded: ^$ matches no
		// proxy name, which leaves the group every node in the provider.
		return "^$"
	}
	return combineFilters(filters)
}

// buildBuckets groups the pool by region and returns the buckets the tunnels
// draw from, largest first. Regions smaller than MajorRegionNodes merge into the
// mixed bucket, and when the tunnels are fewer than the buckets the smallest of
// the remaining ones are folded in as well, so every node still has a tunnel
// while the rest of the tunnels stay free for the weighted pass.
func buildBuckets(nodes []string, tunnelCount int) []frontBucket {
	counts := make(map[string]int, len(nodes))
	order := make([]string, 0, len(nodes))
	for _, name := range nodes {
		code := RegionOf(name).Code
		if _, ok := counts[code]; !ok {
			order = append(order, code)
		}
		counts[code]++
	}
	if len(counts) == 0 {
		return nil
	}
	buckets := make([]frontBucket, 0, len(counts))
	major := make([]string, 0, len(counts))
	minor := make([]string, 0, len(counts))
	for _, code := range order {
		// The unknown bucket has no positive filter, so it never merges into the
		// mixed bucket: it always keeps a bucket of its own.
		if code == UnknownRegion || counts[code] >= MajorRegionNodes {
			major = append(major, code)
			continue
		}
		minor = append(minor, code)
	}
	for _, code := range major {
		bucket := frontBucket{
			code:    code,
			nodes:   counts[code],
			filter:  RegionFilter(newRegion(code)),
			members: 1,
		}
		if code == UnknownRegion {
			// "No country" cannot be written as a positive regex, so this bucket
			// excludes every region the pool claims instead. Without this the
			// nodes whose names carry no recognisable country are read, counted
			// in the statistics and then never handed to a tunnel.
			bucket.filter = ""
			bucket.exclude = unclaimedFilter(order)
		}
		buckets = append(buckets, bucket)
	}
	if len(minor) > 0 {
		filters := make([]string, 0, len(minor))
		total := 0
		for _, code := range minor {
			filters = append(filters, RegionFilter(newRegion(code)))
			total += counts[code]
		}
		buckets = append(buckets, frontBucket{
			code:    MixedRegion,
			nodes:   total,
			filter:  combineFilters(filters),
			members: len(minor),
		})
	}
	sortBuckets(buckets)
	budget := tunnelCount - tunnelCount/3
	if budget < 2 {
		// A single tunnel has nothing to spread: folding every bucket into the
		// mixed one would throw away the region split for no gain.
		budget = 2
	}
	return foldIntoMixed(buckets, budget)
}

// AllocateFronts decides which region each tunnel dials through. Regions with at
// least MajorRegionNodes nodes start with a bucket of their own; the smaller ones
// merge into one mixed bucket that counts as a single region. When there are
// fewer tunnels than buckets the smallest buckets are folded into that mixed
// bucket as well, so no region is left without a way out: the merged group dials
// whichever of its regions has a working node, and when that node dies the group
// moves on to the next region instead of re-registering WARP devices.
//
// Every bucket then takes one tunnel, so a region is never skipped while another
// bucket sits on idle nodes, and the tunnels that remain are handed out by
// weight, so a pool holding hundreds of nodes gets more than a single exit. The
// number of tunnels per bucket is never fixed: it falls out of the weights.
func AllocateFronts(nodes []string, tunnelCount int) []Placement {
	return AllocateFrontsWeighted(nodes, tunnelCount, nil)
}

// AllocateFrontsWeighted is AllocateFronts with observed per-region latency.
// Region weight dominates: a bucket's weight is linear in its node count and
// the latency only discounts it within a factor of two, so a big pool that is
// a little slower still gets the tunnels. Latency breaks the ties the node
// count cannot, which is what a pool split evenly over countries needs.
func AllocateFrontsWeighted(nodes []string, tunnelCount int, delays map[string]time.Duration) []Placement {
	if tunnelCount <= 0 {
		return nil
	}
	buckets := buildBuckets(nodes, tunnelCount)
	if len(buckets) == 0 {
		return nil
	}
	assigned := make(map[string]int, len(buckets))
	plan := make([]Placement, 0, tunnelCount)
	for _, bucket := range buckets {
		if len(plan) >= tunnelCount {
			break
		}
		plan = append(plan, bucket.placement())
		assigned[bucket.code]++
	}
	// Weight is the node count scaled by the region's measured latency, divided
	// by the tunnels it already holds: the count decides how much of the pool a
	// region gets, the latency sorts out regions of similar size, and the
	// division keeps the handout even instead of piling onto one region. A
	// region is also capped at half the tunnels, so a single country cannot take
	// the whole pool however many nodes it holds.
	capPerRegion := tunnelCount/2 + 1
	for len(plan) < tunnelCount {
		best, bestScore := -1, -1.0
		bestCapped, bestCappedScore := -1, -1.0
		for i, bucket := range buckets {
			score := bucketWeight(bucket, delays) / float64(assigned[bucket.code]+1)
			if assigned[bucket.code] >= capPerRegion {
				if score > bestCappedScore {
					bestCapped, bestCappedScore = i, score
				}
				continue
			}
			if score > bestScore {
				best, bestScore = i, score
			}
		}
		if best < 0 {
			best = bestCapped
		}
		if best < 0 {
			break
		}
		plan = append(plan, buckets[best].placement())
		assigned[buckets[best].code]++
	}
	return plan
}

// latencyHalfWeight is the delay at which a region loses half of its weight.
// It is far wider than the difference between two healthy front nodes, so the
// node count stays the dominant term.
const latencyHalfWeight = 300 * time.Millisecond

// latencyFactor discounts a region's node count by its measured delay, in
// [0.5, 1]. An unmeasured region keeps its full weight, which is what keeps a
// fresh pool allocating by size until the first probe answers.
func latencyFactor(delay time.Duration) float64 {
	if delay <= 0 {
		return 1
	}
	factor := 1 / (1 + float64(delay)/float64(latencyHalfWeight))
	if factor < 0.5 {
		return 0.5
	}
	return factor
}

func bucketWeight(bucket frontBucket, delays map[string]time.Duration) float64 {
	weight := float64(bucket.nodes)
	if delays != nil {
		weight *= latencyFactor(delays[bucket.code])
	}
	return weight
}

// ShardNodes hands every node to exactly one tunnel, so tunnels that share a
// region bucket stop probing the same nodes: the plan holds one placement per
// tunnel, several of which can point at the same bucket, and the nodes of that
// bucket are dealt out among them.
//
// It walks the nodes once and assigns each to its owner in the same pass, which
// is what lets a refresh reuse the compiled placement patterns.
func ShardNodes(nodes []string, plan []Placement) [][]string {
	shards := make([][]string, len(plan))
	if len(plan) == 0 {
		return shards
	}
	for i := range shards {
		shards[i] = make([]string, 0, len(nodes)/len(plan)+1)
	}
	matches := make([]int, 0, len(plan))
	for _, name := range nodes {
		matches = matches[:0]
		for i := range plan {
			if placementSelectsName(plan[i], name) {
				matches = append(matches, i)
			}
		}
		if len(matches) == 0 {
			continue
		}
		slot := matches[int(nodeHash(name))%len(matches)]
		shards[slot] = append(shards[slot], name)
	}
	return shards
}

// ShardNodesFor returns the nodes one placement slot owns. The owner is chosen
// by a stable hash of the node name over the tunnels that could take it, so a
// subscription refresh that keeps the allocation keeps every split exactly: a
// cursor would reshuffle the whole pool on each refresh and tear down live
// tunnels for no reason.
func ShardNodesFor(nodes []string, plan []Placement, slot int) []string {
	if slot < 0 || slot >= len(plan) {
		return nil
	}
	owned := make([]string, 0, len(nodes)/len(plan)+1)
	for _, name := range nodes {
		matches := make([]int, 0, len(plan))
		for i := range plan {
			if placementSelectsName(plan[i], name) {
				matches = append(matches, i)
			}
		}
		if len(matches) == 0 {
			continue
		}
		if matches[int(nodeHash(name))%len(matches)] != slot {
			continue
		}
		owned = append(owned, name)
	}
	return owned
}

// nodeHash is the stable per-node index used to pick its owning tunnel, inlined
// so sharding does not allocate a hash.Hash32 per node.
func nodeHash(name string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	hash := uint32(offset32)
	for i := 0; i < len(name); i++ {
		hash ^= uint32(name[i])
		hash *= prime32
	}
	return hash
}

// placementSelectsName reports whether one node belongs to a placement, using
// the same filter/exclude semantics mihomo applies.
func placementSelectsName(placement Placement, name string) bool {
	if placement.Exclude != "" {
		pattern := placement.excludeRE
		if pattern == nil {
			pattern, _ = regexp.Compile(placement.Exclude)
		}
		if pattern == nil {
			return true
		}
		return !pattern.MatchString(name)
	}
	if placement.Filter == "" {
		return false
	}
	pattern := placement.filterRE
	if pattern == nil {
		pattern, _ = regexp.Compile(placement.Filter)
	}
	if pattern == nil {
		return true
	}
	return pattern.MatchString(name)
}

// NamesFilter renders an explicit node list as the filter a url-test group
// applies. It replaces the region regex once the pool is sharded: the group
// then probes exactly its own nodes instead of every node of its region.
func NamesFilter(names []string) string {
	if len(names) == 0 {
		return ""
	}
	quoted := make([]string, 0, len(names))
	for _, name := range names {
		quoted = append(quoted, regexp.QuoteMeta(name))
	}
	return "^(?:" + strings.Join(quoted, "|") + ")$"
}

// foldIntoMixed merges the smallest buckets into the mixed bucket until at most
// limit buckets are left. The unknown bucket and the mixed bucket itself stay
// put: one is defined by exclusion and the other is the fold target.
func foldIntoMixed(buckets []frontBucket, limit int) []frontBucket {
	for len(buckets) > limit {
		victim := -1
		for i := len(buckets) - 1; i >= 0; i-- {
			if buckets[i].code == UnknownRegion || buckets[i].code == MixedRegion {
				continue
			}
			victim = i
			break
		}
		if victim < 0 {
			break
		}
		folded := buckets[victim]
		buckets = append(buckets[:victim], buckets[victim+1:]...)
		target := -1
		for i := range buckets {
			if buckets[i].code == MixedRegion {
				target = i
				break
			}
		}
		if target < 0 {
			buckets = append(buckets, frontBucket{code: MixedRegion})
			target = len(buckets) - 1
		}
		mixed := &buckets[target]
		if mixed.members == 0 {
			// A freshly created mixed bucket takes the filter as-is.
			mixed.filter = folded.filter
			mixed.nodes = folded.nodes
			mixed.members = folded.members
			continue
		}
		mixed.nodes += folded.nodes
		mixed.members += folded.members
		filters := []string{mixed.filter}
		if folded.filter != "" {
			filters = append(filters, folded.filter)
		}
		mixed.filter = combineFilters(filters)
	}
	sortBuckets(buckets)
	return buckets
}

// sortBuckets orders buckets largest first, which is the order tunnels are
// handed out and the order buckets are folded away in.
func sortBuckets(buckets []frontBucket) {
	sort.SliceStable(buckets, func(i, j int) bool {
		if buckets[i].nodes != buckets[j].nodes {
			return buckets[i].nodes > buckets[j].nodes
		}
		return buckets[i].code < buckets[j].code
	})
}

// placement renders a bucket as the value a tunnel carries. The selector is
// compiled here, once per bucket, rather than inside the sharding loop.
func (b frontBucket) placement() Placement {
	placement := Placement{Region: newRegion(b.code), Filter: b.filter, Exclude: b.exclude, Nodes: b.nodes}
	placement.compile()
	return placement
}

// combineFilters merges region filters into one alternation, so a mixed bucket
// matches the nodes of every region it merged.
func combineFilters(filters []string) string {
	parts := make([]string, 0, len(filters))
	for _, filter := range filters {
		inner := strings.TrimSuffix(strings.TrimPrefix(filter, "(?i)("), ")")
		if inner == "" {
			continue
		}
		parts = append(parts, inner)
	}
	if len(parts) == 0 {
		return unknownFilter.String()
	}
	return "(?i)(" + strings.Join(parts, "|") + ")"
}

func matchesUnknown(nodes []string) bool {
	for _, name := range nodes {
		if unknownFilter.MatchString(name) {
			return true
		}
	}
	return false
}

// ParseNodeNames pulls the node names out of a mihomo/Clash proxy list. It is a
// shape reader, not a YAML parser: the gateway has no YAML dependency and only
// needs the names to bucket nodes by region. Anything it cannot read simply
// leaves the pool unallocated, which the caller handles.
func ParseNodeNames(body []byte) []string {
	names := make([]string, 0, 256)
	inProxies := false
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "	")
		// A top-level key ends the previous block; proxies themselves may start
		// at column zero ("- name: ..."), which is how most Clash providers are
		// written, so a bare list item must not be mistaken for a key.
		if !indented && !strings.HasPrefix(trimmed, "-") {
			inProxies = strings.HasPrefix(trimmed, "proxies:")
			continue
		}
		if !inProxies || !strings.HasPrefix(trimmed, "- name:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trimmed, "- name:"))
		value = strings.Trim(value, `"'`)
		if value != "" {
			names = append(names, value)
		}
	}
	return names
}

// ParseNodeHosts maps every proxy name in a provider file to the host it dials.
// It reads the same block shape ParseNodeNames does — a "- name:" line opens a
// node and its "server:" line carries an IP or a domain — because that is what
// the pool file is, and the controller API never reports a node's address.
func ParseNodeHosts(body []byte) map[string]string {
	hosts := make(map[string]string, 256)
	inProxies := false
	name := ""
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if !indented && !strings.HasPrefix(trimmed, "-") {
			inProxies = strings.HasPrefix(trimmed, "proxies:")
			name = ""
			continue
		}
		if !inProxies {
			continue
		}
		if strings.HasPrefix(trimmed, "- name:") {
			name = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "- name:")), `"'`)
			continue
		}
		if name == "" || !strings.HasPrefix(trimmed, "server:") {
			continue
		}
		value := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "server:")), `"'`)
		if value != "" {
			hosts[name] = value
		}
	}
	return hosts
}
