package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIplKey(t *testing.T) {
	cases := map[string]string{
		"1.2.3.4":                   "1.2.3.4",
		" 1.2.3.4 ":                 "1.2.3.4",
		"::ffff:5.6.7.8":            "5.6.7.8",
		"[2001:db8:1:2:aaaa::1]":    "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb:cccc::9": "2001:db8:1:2::/64",
		"127.0.0.1":                 "",
		"::1":                       "",
		"0.0.0.0":                   "",
		"example.com":               "",
		"":                          "",
		"fe80::1%eth0":              "fe80::/64",
	}
	for in, want := range cases {
		if got := iplKey(in); got != want {
			t.Errorf("iplKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIplBookOneSlot(t *testing.T) {
	b := newIplBook()
	t0 := time.Unix(1000, 0)
	if got := b.step(t0, []string{"1.1.1.1"}, 1); len(got) != 0 {
		t.Fatalf("first IP blocked: %v", got)
	}
	// a second IP arrives: the newer one is blocked, the first keeps working
	got := b.step(t0.Add(10*time.Second), []string{"1.1.1.1", "2.2.2.2"}, 1)
	if !reflect.DeepEqual(got, []string{"2.2.2.2"}) {
		t.Fatalf("want 2.2.2.2 blocked, got %v", got)
	}
	// both still trying: no change
	got = b.step(t0.Add(20*time.Second), []string{"1.1.1.1", "2.2.2.2"}, 1)
	if !reflect.DeepEqual(got, []string{"2.2.2.2"}) {
		t.Fatalf("still want 2.2.2.2 blocked, got %v", got)
	}
	// the first goes away; within iplHold it keeps its slot
	got = b.step(t0.Add(40*time.Second), []string{"2.2.2.2"}, 1)
	if !reflect.DeepEqual(got, []string{"2.2.2.2"}) {
		t.Fatalf("slot released too early: %v", got)
	}
	// after iplHold the slot frees and the blocked IP is let go
	got = b.step(t0.Add(20*time.Second+iplHold+time.Second), []string{"2.2.2.2"}, 1)
	if len(got) != 0 {
		t.Fatalf("want released, got %v", got)
	}
	// next round it is allowed (it keeps trying)
	got = b.step(t0.Add(20*time.Second+iplHold+11*time.Second), []string{"2.2.2.2"}, 1)
	if len(got) != 0 || len(b.seen) != 1 || b.seen["2.2.2.2"] == nil {
		t.Fatalf("want 2.2.2.2 allowed, got blocked=%v seen=%v", got, b.seen)
	}
	// the old one comes back: now it is the newest, so it is blocked
	got = b.step(t0.Add(20*time.Second+iplHold+21*time.Second), []string{"1.1.1.1", "2.2.2.2"}, 1)
	if !reflect.DeepEqual(got, []string{"1.1.1.1"}) {
		t.Fatalf("want 1.1.1.1 blocked, got %v", got)
	}
}

func TestIplBookTwoSlotsAndRaise(t *testing.T) {
	b := newIplBook()
	t0 := time.Unix(5000, 0)
	b.step(t0, []string{"1.1.1.1"}, 2)
	b.step(t0.Add(time.Second), []string{"1.1.1.1", "2.2.2.2"}, 2)
	got := b.step(t0.Add(2*time.Second), []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}, 2)
	if !reflect.DeepEqual(got, []string{"3.3.3.3", "4.4.4.4"}) {
		t.Fatalf("want 3,4 blocked, got %v", got)
	}
	// limit raised to 3: one of the blocked ones is released
	got = b.step(t0.Add(3*time.Second), []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}, 3)
	if len(got) != 1 {
		t.Fatalf("want one still blocked, got %v", got)
	}
	// limit off: nothing blocked
	if got = b.step(t0.Add(4*time.Second), []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"}, 0); len(got) != 0 {
		t.Fatalf("unlimited must block nothing, got %v", got)
	}
}

func TestIplBookBlockHold(t *testing.T) {
	b := newIplBook()
	t0 := time.Unix(9000, 0)
	b.step(t0, []string{"1.1.1.1"}, 1)
	if got := b.step(t0.Add(time.Second), []string{"1.1.1.1", "9.9.9.9"}, 1); len(got) != 1 {
		t.Fatalf("want blocked, got %v", got)
	}
	// 9.9.9.9 is never seen again while 1.1.1.1 stays: released after iplBlockHold
	var got []string
	for s := 10 * time.Second; s < iplBlockHold+20*time.Second; s += 10 * time.Second {
		got = b.step(t0.Add(s), []string{"1.1.1.1"}, 1)
	}
	if len(got) != 0 {
		t.Fatalf("want released after the block hold, got %v", got)
	}
}

func TestParseOnlineAll(t *testing.T) {
	out := `{
  "users": [
    {"email": "ali", "ips": [{"ip": "1.2.3.4", "lastSeen": "1766740000"}, {"ip": "2001:db8::5", "lastSeen": 1766740001}]},
    {"email": "ali~psi-de", "ips": [{"ip": "5.6.7.8"}]}
  ]
}`
	m, err := parseOnlineAll(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m["ali"], []string{"1.2.3.4", "2001:db8::5"}) || !reflect.DeepEqual(m["ali~psi-de"], []string{"5.6.7.8"}) {
		t.Fatalf("got %v", m)
	}
	if m, err := parseOnlineAll("{}"); err != nil || len(m) != 0 {
		t.Fatalf("empty: %v %v", m, err)
	}
	if m, err := parseOnlineAll(""); err != nil || len(m) != 0 {
		t.Fatalf("blank: %v %v", m, err)
	}
}

func TestParseRuleTags(t *testing.T) {
	out := `{"rules": [{"tag": "api"}, {"tag": "xo-ipl-block", "ruleTag": "xo-ipl-abc"}, {"tag": "direct", "ruleTag": "xo-ips-psi-ca-in"}]}`
	tags, err := parseRuleTags(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tags, []string{"xo-ipl-abc", "xo-ips-psi-ca-in"}) {
		t.Fatalf("got %v", tags)
	}
}

const iplTestCfg = `{
  "api": {"tag": "api", "services": ["HandlerService", "StatsService"]},
  "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}}, "system": {"statsInboundUplink": true}},
  "outbounds": [{"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      {"type": "field", "ruleTag": "xo-ips-psi-de-udns", "user": ["ali~psi-de"], "network": "udp", "port": "53", "outboundTag": "xo-ips-dns-psi-de"},
      {"type": "field", "ruleTag": "xo-ips-psi-de-uudp", "user": ["ali~psi-de"], "network": "udp", "balancerTag": "xo-ips-ub-psi-de"},
      {"type": "field", "ruleTag": "xo-ips-psi-de-user", "user": ["ali~psi-de"], "outboundTag": "xo-ips-psi-de"},
      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}
    ],
    "balancers": [{"tag": "xo-ips-ub-psi-de", "selector": ["xo-ips-lb-psi-de"], "strategy": {"type": "random"}, "fallbackTag": "xo-ips-block"}]
  }
}`

func TestIplConfigParts(t *testing.T) {
	v, err := ParseOrdered([]byte(iplTestCfg))
	if err != nil {
		t.Fatal(err)
	}
	root := asMap(v)
	if iplReady(root) || hasUserOnline(root) {
		t.Fatal("ready before the parts were added")
	}
	iplConfigParts(root)
	if !iplReady(root) {
		t.Fatal("not ready after iplConfigParts")
	}
	first := string(EncodeIndent(root))
	iplConfigParts(root)
	if string(EncodeIndent(root)) != first {
		t.Fatal("iplConfigParts is not idempotent")
	}
	if !reflect.DeepEqual(asArr(path(root, "api", "services")), []any{"HandlerService", "StatsService", "RoutingService"}) {
		t.Fatalf("routing API not added: %s", EncodeIndent(root.Get("api")))
	}
	l0 := asMap(path(root, "policy", "levels", "0"))
	if l0.Get("statsUserUplink") != true || l0.Get("statsUserOnline") != true {
		t.Fatalf("level 0 lost a key: %s", EncodeIndent(l0))
	}
	obs := asArr(root.Get("outbounds"))
	if asStr(asMap(obs[0]).Get("tag")) != "direct" || asStr(asMap(obs[len(obs)-1]).Get("tag")) != iplBlockTag {
		t.Fatalf("the blackhole must be appended, the default outbound stays first: %s", EncodeIndent(obs))
	}
	// routing is untouched
	v2, _ := ParseOrdered([]byte(iplTestCfg))
	if string(EncodeIndent(root.Get("routing"))) != string(EncodeIndent(asMap(v2).Get("routing"))) {
		t.Fatal("iplConfigParts changed routing")
	}
}

func TestIplRoutingDoc(t *testing.T) {
	v, _ := ParseOrdered([]byte(iplTestCfg))
	root := asMap(v)
	r := iplRule([]string{"ali", "ali~psi-de"}, []string{"2001:db8::/64", "9.9.9.9"})
	tag := asStr(r.Get("ruleTag"))
	if !strings.HasPrefix(tag, iplPrefix) || len(tag) != len(iplPrefix)+12 {
		t.Fatalf("bad tag %q", tag)
	}
	if r2 := iplRule([]string{"ali", "ali~psi-de"}, []string{"9.9.9.9"}); asStr(r2.Get("ruleTag")) == tag {
		t.Fatal("tag must change with the blocked IPs")
	}
	doc, err := iplRoutingDoc(root, []*OMap{r})
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Routing struct {
			DomainStrategy string           `json:"domainStrategy"`
			Rules          []map[string]any `json:"rules"`
			Balancers      []map[string]any `json:"balancers"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	rs := d.Routing.Rules
	if len(rs) != 5 || rs[0]["ruleTag"] != tag || rs[0]["outboundTag"] != iplBlockTag {
		t.Fatalf("our rule must be first, then all 4 of the file: %s", doc)
	}
	if !reflect.DeepEqual(rs[0]["source"], []any{"2001:db8::/64", "9.9.9.9"}) || !reflect.DeepEqual(rs[0]["user"], []any{"ali", "ali~psi-de"}) {
		t.Fatalf("rule content: %v", rs[0])
	}
	// the file's rules follow in order, DNS rule intact
	if rs[1]["ruleTag"] != "xo-ips-psi-de-udns" || rs[1]["outboundTag"] != "xo-ips-dns-psi-de" || rs[1]["port"] != "53" ||
		rs[2]["balancerTag"] != "xo-ips-ub-psi-de" || rs[4]["outboundTag"] != "api" {
		t.Fatalf("file rules changed: %s", doc)
	}
	if len(d.Routing.Balancers) != 1 || d.Routing.Balancers[0]["fallbackTag"] != "xo-ips-block" || d.Routing.DomainStrategy != "AsIs" {
		t.Fatalf("balancers / domainStrategy lost: %s", doc)
	}
	// a stray xo-ipl rule in the file is never sent twice
	rt := asMap(root.Get("routing"))
	rt.Set("rules", append([]any{r}, asArr(rt.Get("rules"))...))
	doc, _ = iplRoutingDoc(root, []*OMap{r})
	if strings.Count(string(doc), tag) != 1 {
		t.Fatalf("rule sent twice: %s", doc)
	}
}

func TestIplDiff(t *testing.T) {
	add, del := iplDiff(map[string]bool{"xo-ipl-a": true, "xo-ipl-b": true}, map[string]bool{"xo-ipl-b": true, "xo-ipl-c": true})
	if !reflect.DeepEqual(add, []string{"xo-ipl-c"}) || !reflect.DeepEqual(del, []string{"xo-ipl-a"}) {
		t.Fatalf("add %v del %v", add, del)
	}
}

func TestApplyLimitsMaxIPs(t *testing.T) {
	m := &ClientMeta{Email: "ali", MaxIPs: 2}
	applyLimits(m, clientReq{}, false)
	if m.MaxIPs != 2 {
		t.Fatal("nil maxIPs must keep the value")
	}
	n := -3
	applyLimits(m, clientReq{MaxIPs: &n}, false)
	if m.MaxIPs != 0 {
		t.Fatalf("negative must clamp to 0, got %d", m.MaxIPs)
	}
	n = 1
	applyLimits(m, clientReq{MaxIPs: &n}, false)
	if m.MaxIPs != 1 {
		t.Fatalf("got %d", m.MaxIPs)
	}
	b, _ := json.Marshal(ClientMeta{Email: "x"})
	if strings.Contains(string(b), "maxIPs") {
		t.Fatal("maxIPs 0 must be omitted from state.json")
	}
}

func TestIplBooksRoundTrip(t *testing.T) {
	now := time.Unix(100000, 0)
	b := newIplBook()
	b.step(now.Add(-20*time.Second), []string{"1.1.1.1"}, 1)
	b.step(now.Add(-10*time.Second), []string{"1.1.1.1", "2.2.2.2"}, 1)
	old := newIplBook()
	old.seen["9.9.9.9"] = &iplIP{first: now.Add(-time.Hour), last: now.Add(-time.Hour)}
	books := iplDecode(iplEncode(map[string]*iplBook{"ali": b, "old": old}), now)
	if _, ok := books["old"]; ok {
		t.Fatal("stale book kept")
	}
	nb := books["ali"]
	if nb == nil || nb.seen["1.1.1.1"] == nil || nb.blocked["2.2.2.2"] == nil || !nb.seen["1.1.1.1"].first.Equal(now.Add(-20*time.Second)) {
		t.Fatalf("round trip lost data: %+v", nb)
	}
	// after a restart the first IP keeps priority even if both show up at once
	if got := nb.step(now, []string{"2.2.2.2", "1.1.1.1"}, 1); !reflect.DeepEqual(got, []string{"2.2.2.2"}) {
		t.Fatalf("priority lost after reload: %v", got)
	}
}
