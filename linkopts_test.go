package main

import (
	"net/url"
	"strings"
	"testing"
)

func loInbounds() []*OMap {
	cl := func() any {
		return []any{om("id", "1cf0201f-241e-4cfe-81db-b7f71cd255e2", "password", "pw", "email", "u1")}
	}
	tlsS := func(alpn ...any) *OMap {
		t := om("serverName", "a.example.com", "certificates", []any{om("certificateFile", "/c", "keyFile", "/k")})
		if len(alpn) > 0 {
			t.Set("alpn", alpn)
		}
		return t
	}
	return []*OMap{
		om("tag", "ws-tls", "port", 443, "protocol", "vless", "settings", om("clients", cl(), "decryption", "none"),
			"streamSettings", om("network", "ws", "security", "tls", "tlsSettings", tlsS(), "wsSettings", om("path", "/w"))),
		om("tag", "grpc-tls", "port", 2053, "protocol", "trojan", "settings", om("clients", cl()),
			"streamSettings", om("network", "grpc", "security", "tls", "tlsSettings", tlsS(), "grpcSettings", om("serviceName", "g"))),
		om("tag", "xh-tls", "port", 8443, "protocol", "vless", "settings", om("clients", cl(), "decryption", "none"),
			"streamSettings", om("network", "xhttp", "security", "tls", "tlsSettings", tlsS("h2", "http/1.1"), "xhttpSettings", om("path", "/x", "mode", "auto"))),
		om("tag", "xh-pinned", "port", 2083, "protocol", "vless", "settings", om("clients", cl(), "decryption", "none"),
			"streamSettings", om("network", "xhttp", "security", "tls", "tlsSettings", tlsS(), "xhttpSettings", om("path", "/x", "mode", "packet-up"))),
		ddRealityInbound(),
		om("tag", "vm-ws", "port", 2096, "protocol", "vmess", "settings", om("clients", cl()),
			"streamSettings", om("network", "ws", "security", "tls", "tlsSettings", tlsS(), "wsSettings", om("path", "/v"))),
		om("tag", "raw-none", "port", 1234, "protocol", "vless", "settings", om("clients", cl(), "decryption", "none"),
			"streamSettings", om("network", "raw", "security", "none")),
	}
}

func loLinks(t *testing.T) []string {
	var out []string
	relays := []Relay{{Address: "104.16.1.1", Port: 2053, Name: "cf"}, {Address: "5.5.5.5", Name: "dd", DD: &ddTarget{Addr: "9.9.9.9"}}}
	for _, ib := range loInbounds() {
		c := asMap(asArr(path(ib, "settings", "clients"))[0])
		l, rl := ClientLinks(ib, c, "a.example.com", relays)
		out = append(out, l)
		out = append(out, rl...)
	}
	return out
}

func loQ(t *testing.T, link string) url.Values {
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// No options saved: every link is byte for byte what it was before.
func TestLinkOptsNoneUnchanged(t *testing.T) {
	defer func(o func(string, string) string, p func(string) LinkOpt) { linkExitCC, linkOptOf = o, p }(linkExitCC, linkOptOf)
	linkExitCC = nil
	linkOptOf = nil
	before := loLinks(t)
	linkOptOf = func(string) LinkOpt { return LinkOpt{} }
	after := loLinks(t)
	if strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Fatalf("links changed with no options\n%v\n%v", before, after)
	}
	// options for another inbound do not touch these
	linkOptOf = func(tag string) LinkOpt {
		if tag == "other" {
			return LinkOpt{FP: "firefox", ALPN: "h2", Mode: "stream-one", MaxConn: 4}
		}
		return LinkOpt{}
	}
	if strings.Join(before, "\n") != strings.Join(loLinks(t), "\n") {
		t.Fatal("options of another inbound leaked")
	}
}

func TestLinkOptsApplied(t *testing.T) {
	defer func(o func(string, string) string, p func(string) LinkOpt) { linkExitCC, linkOptOf = o, p }(linkExitCC, linkOptOf)
	linkExitCC = nil
	opt := LinkOpt{FP: "firefox", ALPN: "h2", Mode: "stream-up", MaxConn: 4}
	linkOptOf = func(string) LinkOpt { return opt }
	ibs := loInbounds()
	link := func(i int) string {
		c := asMap(asArr(path(ibs[i], "settings", "clients"))[0])
		return ClientLink(ibs[i], c, "a.example.com")
	}
	// WS: h2 is not possible, the link keeps no alpn; fp changes; no extra
	q := loQ(t, link(0))
	if q.Get("fp") != "firefox" || q.Get("alpn") != "" || q.Get("extra") != "" || q.Get("mode") != "" {
		t.Fatalf("ws: %v", q)
	}
	opt.ALPN = "h2,http/1.1"
	if q = loQ(t, link(0)); q.Get("alpn") != "http/1.1" {
		t.Fatalf("ws alpn: %v", q)
	}
	// gRPC keeps only h2
	if q = loQ(t, link(1)); q.Get("alpn") != "h2" {
		t.Fatalf("grpc alpn: %v", q)
	}
	// XHTTP on mode auto: mode, alpn, xmux
	opt.ALPN = "h3,h2"
	q = loQ(t, link(2))
	if q.Get("mode") != "stream-up" || q.Get("alpn") != "h2" || q.Get("extra") != `{"xmux":{"maxConnections":4}}` {
		t.Fatalf("xhttp: %v", q)
	}
	// through a relay (CDN edge) h3 is kept
	_, rl0 := ClientLinks(ibs[2], asMap(asArr(path(ibs[2], "settings", "clients"))[0]), "a.example.com", []Relay{{Address: "104.16.1.1", Port: 2053}})
	if q = loQ(t, rl0[0]); q.Get("alpn") != "h3,h2" {
		t.Fatalf("relay alpn: %v", q)
	}
	// a server pinned to packet-up keeps its mode
	if q = loQ(t, link(3)); q.Get("mode") != "packet-up" {
		t.Fatalf("pinned: %v", q)
	}
	// REALITY: fp yes, alpn never
	if q = loQ(t, link(4)); q.Get("fp") != "firefox" || q.Get("alpn") != "" {
		t.Fatalf("reality: %v", q)
	}
	// DirectDL extra keeps its download leg and gets xmux too
	ib := ibs[4]
	c := asMap(asArr(path(ib, "settings", "clients"))[0])
	_, rl := ClientLinks(ib, c, "h", []Relay{{Address: "5.5.5.5", Name: "m", DD: &ddTarget{Addr: "9.9.9.9"}}})
	ex := loQ(t, rl[1]).Get("extra")
	if !strings.Contains(ex, `"downloadSettings"`) || !strings.Contains(ex, `"fingerprint":"firefox"`) || !strings.HasSuffix(ex, `"xmux":{"maxConnections":4}}`) {
		t.Fatalf("dd extra: %s", ex)
	}
	// fingerprints REALITY / gRPC cannot use keep the old one
	opt.FP = "ios"
	if q = loQ(t, link(4)); q.Get("fp") != "chrome" {
		t.Fatalf("reality ios: %v", q)
	}
	opt.FP = "android"
	if q = loQ(t, link(1)); q.Get("fp") != "chrome" {
		t.Fatalf("grpc android: %v", q)
	}
	if q = loQ(t, link(0)); q.Get("fp") != "android" {
		t.Fatalf("ws android: %v", q)
	}
	// plain raw: nothing to change
	if q = loQ(t, link(6)); q.Get("fp") != "" || q.Get("alpn") != "" {
		t.Fatalf("raw: %v", q)
	}
}

func TestLinkOptValid(t *testing.T) {
	for _, o := range []LinkOpt{{FP: "opera"}, {Mode: "x"}, {ALPN: "spdy"}, {MaxConn: 500}} {
		if validLinkOpt(o) == nil {
			t.Fatalf("accepted %+v", o)
		}
	}
	if err := validLinkOpt(LinkOpt{FP: "randomized", ALPN: "h3,h2", Mode: "stream-one", MaxConn: 8}); err != nil {
		t.Fatal(err)
	}
}
