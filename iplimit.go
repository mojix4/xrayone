package main

// Per-client IP limit (ClientMeta.MaxIPs, 0 = unlimited).
//
// Xray counts the source IPs of each user's open connections when the
// policy level has statsUserOnline (this file turns it on, with a blackhole
// outbound of its own, on the first config write after a client gets a
// limit). Every iplEvery (5 s) the panel reads all users' online IPs in one call
// (`xray api statsonlineiplist -all`), folds a client's per-country configs
// (name~exit) into the client, and keeps a small book per limited client:
//
//   - an IP the client is using keeps its place (first seen) while Xray
//     still lists it, and for iplHold after its last connection closed;
//   - when more distinct IPs are online than the limit, the earliest-seen
//     ones stay allowed and the newest extra ones are blocked;
//   - a blocked IP is released when a slot frees up (an allowed IP went
//     away), or iplBlockHold after it was last seen trying.
//
// Blocking is one routing rule per client, put in front of every other rule
// at run time through the routing API (never written to config.json):
//   {ruleTag: xo-ipl-<hash>, user: [client, client~exit...], source: [ips],
//    outboundTag: xo-ipl-block}
// Xray's API can only append rules or replace the whole list, so adding a
// rule replaces the running list with ours + the rules and balancers of
// config.json (which is what is running: config writes and core restarts
// hold the same lock). Removing only takes our rules out by tag. A core
// restart drops our rules; the loop notices (lsrules) and puts them back.
// IPv6 addresses count (and are blocked) per /64; loopback and the
// addresses of middle servers / relays are never counted.

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	iplPrefix    = "xo-ipl-"
	iplBlockTag  = "xo-ipl-block"
	iplEvery     = 5 * time.Second  // online IPs are read this often
	iplCheck     = 30 * time.Second // the running rules are checked (lsrules) at least this often
	iplHold      = 45 * time.Second // an allowed IP keeps its slot this long after its last connection
	iplBlockHold = 5 * time.Minute  // a blocked IP not seen trying for this long is released
)

type iplIP struct {
	first, last time.Time
}

// iplBook is one limited client's IPs.
type iplBook struct {
	seen    map[string]*iplIP // allowed
	blocked map[string]*iplIP
}

func newIplBook() *iplBook {
	return &iplBook{seen: map[string]*iplIP{}, blocked: map[string]*iplIP{}}
}

// step takes the IP keys Xray lists as online now and returns the keys to
// block (sorted). max <= 0 clears everything.
func (b *iplBook) step(now time.Time, online []string, max int) []string {
	for _, k := range online {
		if e := b.blocked[k]; e != nil {
			e.last = now
			continue
		}
		if e := b.seen[k]; e != nil {
			e.last = now
		} else {
			b.seen[k] = &iplIP{first: now, last: now}
		}
	}
	for k, e := range b.seen {
		if now.Sub(e.last) > iplHold {
			delete(b.seen, k)
		}
	}
	if max <= 0 {
		b.blocked = map[string]*iplIP{}
		return nil
	}
	if len(b.seen) > max {
		order := b.ordered()
		for _, k := range order[max:] {
			b.blocked[k] = &iplIP{first: now, last: b.seen[k].last}
			delete(b.seen, k)
		}
	}
	// a free slot: release the blocked IPs seen most recently (if they are
	// still trying they show up again and take the slot)
	if free := max - len(b.seen); free > 0 && len(b.blocked) > 0 {
		keys := make([]string, 0, len(b.blocked))
		for k := range b.blocked {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			ei, ej := b.blocked[keys[i]], b.blocked[keys[j]]
			if !ei.last.Equal(ej.last) {
				return ei.last.After(ej.last)
			}
			return keys[i] < keys[j]
		})
		for i := 0; i < free && i < len(keys); i++ {
			delete(b.blocked, keys[i])
		}
	}
	for k, e := range b.blocked {
		if now.Sub(e.last) > iplBlockHold {
			delete(b.blocked, k)
		}
	}
	out := make([]string, 0, len(b.blocked))
	for k := range b.blocked {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ordered: allowed keys, earliest first.
func (b *iplBook) ordered() []string {
	keys := make([]string, 0, len(b.seen))
	for k := range b.seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ei, ej := b.seen[keys[i]], b.seen[keys[j]]
		if !ei.first.Equal(ej.first) {
			return ei.first.Before(ej.first)
		}
		return keys[i] < keys[j]
	})
	return keys
}

// iplKey: what one "IP" is for the limit: the IPv4 address, or the /64 of
// an IPv6 one (privacy addresses change inside it). "" = not counted.
func iplKey(ip string) string {
	ip = strings.TrimSpace(strings.Trim(strings.TrimSpace(ip), "[]"))
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		ip = ip[:i]
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.IsLoopback() || a.IsUnspecified() {
		return ""
	}
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ""
	}
	return p.String()
}

// parseOnlineAll reads `statsonlineiplist -all`: email -> online IPs.
func parseOnlineAll(out string) (map[string][]string, error) {
	out = strings.TrimSpace(out)
	if i := strings.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	if out == "" {
		return map[string][]string{}, nil
	}
	var res struct {
		Users []struct {
			Email string            `json:"email"`
			Ips   []json.RawMessage `json:"ips"`
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, err
	}
	m := map[string][]string{}
	for _, u := range res.Users {
		for _, raw := range u.Ips {
			var e struct {
				IP string `json:"ip"`
			}
			if json.Unmarshal(raw, &e) == nil && e.IP != "" {
				m[u.Email] = append(m[u.Email], e.IP)
			}
		}
	}
	return m, nil
}

// parseRuleTags reads `lsrules`: the ruleTags of the running rules.
func parseRuleTags(out string) ([]string, error) {
	out = strings.TrimSpace(out)
	if i := strings.IndexByte(out, '{'); i > 0 {
		out = out[i:]
	}
	if out == "" {
		return nil, nil
	}
	var res struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, err
	}
	var tags []string
	for _, r := range res.Rules {
		for _, k := range []string{"ruleTag", "rule_tag", "RuleTag"} {
			if s, ok := r[k].(string); ok && s != "" {
				tags = append(tags, s)
				break
			}
		}
	}
	return tags, nil
}

// iplRule is one client's block rule.
func iplRule(emails, keys []string) *OMap {
	h := sha1.Sum([]byte(strings.Join(emails, ",") + "|" + strings.Join(keys, ",")))
	us := make([]any, len(emails))
	for i, e := range emails {
		us[i] = e
	}
	src := make([]any, len(keys))
	for i, k := range keys {
		src[i] = k
	}
	return om("type", "field", "ruleTag", iplPrefix+hex.EncodeToString(h[:6]), "user", us, "source", src, "outboundTag", iplBlockTag)
}

// iplRoutingDoc: what `adrules` (replace) gets: our rules first, then the
// rules and balancers of config.json.
func iplRoutingDoc(root *OMap, ours []*OMap) ([]byte, error) {
	rt := asMap(root.Get("routing"))
	rules := []any{}
	for _, r := range ours {
		rules = append(rules, r)
	}
	var bal []any
	ds := ""
	if rt != nil {
		for _, v := range asArr(rt.Get("rules")) {
			if strings.HasPrefix(asStr(asMap(v).Get("ruleTag")), iplPrefix) {
				continue // never in the file, but never twice either
			}
			rules = append(rules, v)
		}
		bal = asArr(rt.Get("balancers"))
		ds = asStr(rt.Get("domainStrategy"))
	}
	r := om("rules", rules)
	if ds != "" {
		r.Set("domainStrategy", ds)
	}
	if len(bal) > 0 {
		r.Set("balancers", bal)
	}
	return EncodeIndent(om("routing", r)), nil
}

// iplConfigParts makes the config ready for limits: user online stats on
// every policy level, the routing API (our rules are set through it) and
// the blackhole our rules send to. Only adds.
func iplConfigParts(root *OMap) {
	if api := asMap(root.Get("api")); api != nil && !hasRoutingAPI(root) {
		api.Set("services", append(asArr(api.Get("services")), "RoutingService"))
	}
	pol := asMap(root.Get("policy"))
	if pol == nil {
		pol = NewOMap()
		root.Set("policy", pol)
	}
	levels := asMap(pol.Get("levels"))
	if levels == nil {
		levels = NewOMap()
		pol.Set("levels", levels)
	}
	if !levels.Has("0") {
		levels.Set("0", NewOMap())
	}
	for _, k := range levels.keys {
		l := asMap(levels.Get(k))
		if l == nil {
			continue
		}
		if l.Get("statsUserOnline") != true {
			l.Set("statsUserOnline", true)
		}
	}
	for _, v := range asArr(root.Get("outbounds")) {
		if asStr(asMap(v).Get("tag")) == iplBlockTag {
			return
		}
	}
	obs := asArr(root.Get("outbounds"))
	if len(obs) == 0 {
		ensureOutbounds(root)
		obs = asArr(root.Get("outbounds"))
	}
	root.Set("outbounds", append(obs, om("protocol", "blackhole", "tag", iplBlockTag)))
}

// hasRoutingAPI: the API has the routing service (lsrules / adrules).
func hasRoutingAPI(root *OMap) bool {
	for _, v := range asArr(path(root, "api", "services")) {
		if asStr(v) == "RoutingService" {
			return true
		}
	}
	return false
}

// iplReady: the config has what limits need.
func iplReady(root *OMap) bool {
	if !hasRoutingAPI(root) {
		return false
	}
	levels := asMap(path(root, "policy", "levels"))
	if levels == nil || len(levels.keys) == 0 {
		return false
	}
	for _, k := range levels.keys {
		if l := asMap(levels.Get(k)); l != nil && l.Get("statsUserOnline") != true {
			return false
		}
	}
	for _, v := range asArr(root.Get("outbounds")) {
		if asStr(asMap(v).Get("tag")) == iplBlockTag {
			return true
		}
	}
	return false
}

// iplHook runs inside every ConfigStore.Mutate (like ipsHook); the App sets it.
var iplHook = func(root *OMap) {}

// coreRestarted runs after Mutate / RestoreRaw restarted Xray.
var coreRestarted = func() {}

// ---------- books kept across panel restarts ----------

// iplDisk is the books as saved in ipl-books.json (unix seconds), so a panel
// restart (update) keeps who came first and who is blocked; the running
// core keeps our rules meanwhile.
type iplDisk map[string]struct {
	Seen    map[string][2]int64 `json:"seen,omitempty"`
	Blocked map[string][2]int64 `json:"blocked,omitempty"`
}

func iplEncode(books map[string]*iplBook) []byte {
	d := iplDisk{}
	for email, b := range books {
		e := d[email]
		e.Seen, e.Blocked = map[string][2]int64{}, map[string][2]int64{}
		for k, v := range b.seen {
			e.Seen[k] = [2]int64{v.first.Unix(), v.last.Unix()}
		}
		for k, v := range b.blocked {
			e.Blocked[k] = [2]int64{v.first.Unix(), v.last.Unix()}
		}
		d[email] = e
	}
	out, _ := json.Marshal(d)
	return out
}

// iplDecode reads saved books, dropping what is too old to matter now.
func iplDecode(data []byte, now time.Time) map[string]*iplBook {
	books := map[string]*iplBook{}
	var d iplDisk
	if json.Unmarshal(data, &d) != nil {
		return books
	}
	for email, e := range d {
		b := newIplBook()
		for k, v := range e.Seen {
			if t := time.Unix(v[1], 0); now.Sub(t) <= iplHold {
				b.seen[k] = &iplIP{first: time.Unix(v[0], 0), last: t}
			}
		}
		for k, v := range e.Blocked {
			if t := time.Unix(v[1], 0); now.Sub(t) <= iplBlockHold {
				b.blocked[k] = &iplIP{first: time.Unix(v[0], 0), last: t}
			}
		}
		if len(b.seen)+len(b.blocked) > 0 {
			books[email] = b
		}
	}
	return books
}

// ---------- the App side ----------

type iplState struct {
	mu      sync.Mutex
	books   map[string]*iplBook // client -> book
	online  map[string]int      // client -> distinct IPs online (last read)
	blocked map[string]int      // client -> blocked now
	live    bool                // online stats readable
	poke    chan struct{}
}

var ipl = &iplState{books: map[string]*iplBook{}, online: map[string]int{}, blocked: map[string]int{}, poke: make(chan struct{}, 1)}

func iplPoke() {
	select {
	case ipl.poke <- struct{}{}:
	default:
	}
}

// iplView: what the users list shows for a client.
func iplView(email string) (online, blocked int, live bool) {
	ipl.mu.Lock()
	defer ipl.mu.Unlock()
	return ipl.online[email], ipl.blocked[email], ipl.live
}

func (a *App) iplAny() bool {
	for _, m := range a.store.All() {
		if m.MaxIPs > 0 {
			return true
		}
	}
	return false
}

// iplWrite is the App's iplHook.
func (a *App) iplWrite(root *OMap) {
	if a.iplAny() {
		iplConfigParts(root)
	}
}

// iplEnsure writes the config parts now when a limit needs them.
func (a *App) iplEnsure() error {
	if !a.iplAny() {
		return nil
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		return err
	}
	if iplReady(root) {
		return nil
	}
	return a.cfg.Mutate(func(*OMap) error { return nil })
}

// iplIgnore: addresses that are never counted (middle servers, relays).
func (a *App) iplIgnore() map[string]bool {
	m := map[string]bool{}
	servers, _, _ := a.store.TunnelsCopy()
	for _, s := range servers {
		if k := iplKey(s.Host); k != "" {
			m[k] = true
		}
	}
	a.store.mu.Lock()
	for _, rs := range a.store.Relays {
		for _, r := range rs {
			if k := iplKey(r.Address); k != "" {
				m[k] = true
			}
		}
	}
	a.store.mu.Unlock()
	return m
}

func (a *App) iplBooksFile() string { return filepath.Join(a.store.dir, "ipl-books.json") }

func (a *App) ipLimitLoop() {
	if data, err := os.ReadFile(a.iplBooksFile()); err == nil {
		ipl.mu.Lock()
		ipl.books = iplDecode(data, time.Now())
		ipl.mu.Unlock()
	}
	time.Sleep(5 * time.Second)
	for {
		if err := a.iplRound(time.Now()); err != nil {
			log.Printf("ip limit: %v", err)
		}
		select {
		case <-ipl.poke:
			iplForceCheck()
			time.Sleep(time.Second) // a restarted core needs a moment for its API
		case <-time.After(iplEvery):
		}
	}
}

// iplRound reads who is online, updates the books and makes the running
// rules match.
func (a *App) iplRound(now time.Time) error {
	core := DetectCore()
	if !core.Installed || !core.ConfigOK || core.APIAddr == "" {
		return nil
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		return err
	}
	limits := map[string]int{}
	for _, m := range a.store.All() {
		if m.MaxIPs > 0 && !m.Disabled {
			limits[m.Email] = m.MaxIPs
		}
	}
	ready := iplReady(root)
	if len(limits) > 0 && !ready {
		// a limit was set while the config could not be written: try again
		if err := a.iplEnsure(); err != nil {
			return err
		}
		return nil
	}
	online := map[string][]string{}
	live := false
	if ready || hasUserOnline(root) {
		out, err := run(10*time.Second, core.Bin, "api", "statsonlineiplist", "--server="+core.APIAddr, "-t", "8", "-all")
		if err != nil {
			return fmt.Errorf("statsonlineiplist: %s", trimTo(out, 200))
		}
		if online, err = parseOnlineAll(out); err != nil {
			return fmt.Errorf("statsonlineiplist: %v", err)
		}
		live = true
	}
	ignore := a.iplIgnore()
	// fold per-country configs into their client; one key per IP / v6 /64
	per := map[string]map[string]bool{}
	for email, ips := range online {
		base := email
		if isExtraEmail(email) {
			base, _ = extraBase(email)
		}
		base = a.store.Alias(base)
		for _, ip := range ips {
			if k := iplKey(ip); k != "" && !ignore[k] {
				if per[base] == nil {
					per[base] = map[string]bool{}
				}
				per[base][k] = true
			}
		}
	}
	// the names each client has in the config (client + client~exit)
	names := map[string][]string{}
	for _, v := range asArr(root.Get("inbounds")) {
		for _, cv := range clientsOf(asMap(v)) {
			e := asStr(asMap(cv).Get("email"))
			base := e
			if isExtraEmail(e) {
				base, _ = extraBase(e)
			}
			if _, ok := limits[base]; ok && e != "" {
				names[base] = append(names[base], e)
			}
		}
	}
	var ours []*OMap
	ipl.mu.Lock()
	ipl.live = live
	ipl.online, ipl.blocked = map[string]int{}, map[string]int{}
	for b := range ipl.books {
		if _, ok := limits[b]; !ok {
			delete(ipl.books, b)
		}
	}
	for email, set := range per {
		if _, ok := limits[email]; !ok {
			ipl.online[email] = len(set)
		}
	}
	emails := make([]string, 0, len(limits))
	for e := range limits {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	for _, email := range emails {
		b := ipl.books[email]
		if b == nil {
			b = newIplBook()
			ipl.books[email] = b
		}
		keys := make([]string, 0, len(per[email]))
		for k := range per[email] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		blocked := b.step(now, keys, limits[email])
		ipl.online[email] = len(b.seen)
		ipl.blocked[email] = len(blocked)
		ns := uniqSorted(names[email])
		if len(blocked) > 0 && len(ns) > 0 {
			ours = append(ours, iplRule(ns, blocked))
		}
	}
	saved := iplEncode(ipl.books)
	ipl.mu.Unlock()
	a.iplSaveBooks(saved, now)
	if len(ours) == 0 && len(limits) == 0 && (!a.iplMayHaveRules() || !hasRoutingAPI(root)) {
		iplHadRules = false // no limits, and no routing API to have put rules in
		return nil
	}
	return a.iplSync(core, ours)
}

var (
	iplSavedKeys string // which IPs were in the books at the last save
	iplSavedAt   time.Time
)

// iplSaveBooks writes the books when who is in them changed, and once a
// minute while they hold anything (to keep the last-seen times near).
func (a *App) iplSaveBooks(data []byte, now time.Time) {
	var d iplDisk
	_ = json.Unmarshal(data, &d)
	var keys []string
	for email, e := range d {
		for k := range e.Seen {
			keys = append(keys, email+" s "+k)
		}
		for k := range e.Blocked {
			keys = append(keys, email+" b "+k)
		}
	}
	sort.Strings(keys)
	sig := strings.Join(keys, ",")
	if sig == iplSavedKeys && (sig == "" || now.Sub(iplSavedAt) < time.Minute) {
		return
	}
	if err := writeAtomic(a.iplBooksFile(), data); err != nil {
		log.Printf("ip limit: %v", err)
		return
	}
	iplSavedKeys, iplSavedAt = sig, now
}

// hasUserOnline: some policy level already has statsUserOnline.
func hasUserOnline(root *OMap) bool {
	levels := asMap(path(root, "policy", "levels"))
	if levels == nil {
		return false
	}
	for _, k := range levels.keys {
		if l := asMap(levels.Get(k)); l != nil && l.Get("statsUserOnline") == true {
			return true
		}
	}
	return false
}

// iplHadRules: our rules may be in the running core (true at start, so
// rules left by an earlier panel run are cleaned up)
var iplHadRules = true

func (a *App) iplMayHaveRules() bool { return iplHadRules }

var (
	iplLastWant  string    // our rule tags at the last good sync
	iplLastCheck time.Time // when the running rules were last read
)

// iplSync makes the running rules with our prefix exactly ours. The running
// list is read when what we want changed, after a core restart (poked) and
// at least every iplCheck.
func (a *App) iplSync(core Core, ours []*OMap) error {
	var tagsWant []string
	for _, r := range ours {
		tagsWant = append(tagsWant, asStr(r.Get("ruleTag")))
	}
	sort.Strings(tagsWant)
	sig := strings.Join(tagsWant, ",")
	if sig == iplLastWant && time.Since(iplLastCheck) < iplCheck {
		return nil
	}
	err := a.iplSyncNow(core, ours)
	if err == nil {
		iplLastWant, iplLastCheck = sig, time.Now()
	} else {
		iplLastWant = "\x00" // read again next round
	}
	return err
}

func iplForceCheck() { iplLastWant = "\x00" }

func (a *App) iplSyncNow(core Core, ours []*OMap) error {
	out, err := run(10*time.Second, core.Bin, "api", "lsrules", "--server="+core.APIAddr, "-t", "8")
	if err != nil {
		return fmt.Errorf("lsrules: %s", trimTo(out, 200))
	}
	tags, err := parseRuleTags(out)
	if err != nil {
		return fmt.Errorf("lsrules: %v", err)
	}
	running := map[string]bool{}
	for _, t := range tags {
		if strings.HasPrefix(t, iplPrefix) {
			running[t] = true
		}
	}
	want := map[string]bool{}
	for _, r := range ours {
		want[asStr(r.Get("ruleTag"))] = true
	}
	add, del := iplDiff(running, want)
	iplHadRules = len(want) > 0
	if len(add) == 0 && len(del) == 0 {
		return nil
	}
	if len(add) == 0 {
		args := append([]string{"api", "rmrules", "--server=" + core.APIAddr, "-t", "8"}, del...)
		if out, err := run(15*time.Second, core.Bin, args...); err != nil {
			return fmt.Errorf("rmrules: %s", trimTo(out, 200))
		}
		log.Printf("ip limit: released %d rule(s)", len(del))
		return nil
	}
	// adding: replace the running list with ours + config.json's, under the
	// config lock so the file is what runs
	a.cfg.mu.Lock()
	defer a.cfg.mu.Unlock()
	root, _, err := a.cfg.Load()
	if err != nil {
		return err
	}
	doc, err := iplRoutingDoc(root, ours)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "xo-ipl-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, _ = f.Write(doc)
	f.Close()
	if out, err := run(20*time.Second, core.Bin, "api", "adrules", "--server="+core.APIAddr, "-t", "15", f.Name()); err != nil {
		return fmt.Errorf("adrules: %s", trimTo(out, 300))
	}
	log.Printf("ip limit: %d client(s) with blocked IPs", len(ours))
	return nil
}

func iplDiff(running, want map[string]bool) (add, del []string) {
	for t := range want {
		if !running[t] {
			add = append(add, t)
		}
	}
	for t := range running {
		if !want[t] {
			del = append(del, t)
		}
	}
	sort.Strings(add)
	sort.Strings(del)
	return
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func clampMaxIPs(n int) int {
	if n < 0 {
		return 0
	}
	if n > 1000 {
		return 1000
	}
	return n
}
