package main

import (
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func ddRealityInbound() *OMap {
	return om("tag", "tester-vless-xhttp-reality-59295", "listen", "127.0.0.1", "port", 59295, "protocol", "vless",
		"settings", om("clients", []any{om("id", "1cf0201f-241e-4cfe-81db-b7f71cd255e2", "email", "tester")}, "decryption", "none"),
		"streamSettings", om("network", "xhttp", "security", "reality",
			"realitySettings", om("serverNames", []any{"dl.google.com"}, "shortIds", []any{"1ae2c60b"},
				"privateKey", "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI"),
			"xhttpSettings", om("path", "/69fb68d8")))
}

func TestDirectDLLink(t *testing.T) {
	defer func(o func(string, string) string) { linkExitCC = o }(linkExitCC)
	linkExitCC = nil // names without exit flags here (exitflag_test.go)
	ib := ddRealityInbound()
	c := asMap(asArr(path(ib, "settings", "clients"))[0])
	relays := []Relay{{Address: "94.184.6.138", Name: "Parvaz", Tunnel: "m", DD: &ddTarget{Addr: "194.62.249.115"}}}
	_, rl := ClientLinks(ib, c, "eng.example.ir", relays)
	if len(rl) != 2 {
		t.Fatalf("want normal + DirectDL, got %v", rl)
	}
	if strings.Contains(rl[0], "extra=") || !strings.HasSuffix(rl[0], "-Parvaz") {
		t.Fatalf("normal link changed: %s", rl[0])
	}
	if !strings.HasSuffix(rl[1], "#tester-tester-vless-xhttp-reality-59295-Parvaz-DirectDL") {
		t.Fatalf("name: %s", rl[1])
	}
	u, err := url.Parse(rl[1])
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "94.184.6.138:59295" {
		t.Fatalf("upload host %s", u.Host)
	}
	pbk := pubFromPriv("aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI")
	want := `{"downloadSettings":{"address":"194.62.249.115","port":59295,"network":"xhttp","security":"reality","xhttpSettings":{"path":"/69fb68d8"},"realitySettings":{"serverName":"dl.google.com","publicKey":"` + pbk + `","shortId":"1ae2c60b","fingerprint":"chrome"}}}`
	if got := u.Query().Get("extra"); got != want {
		t.Fatalf("extra\n got %s\nwant %s", got, want)
	}
	// not XHTTP: no DirectDL copy
	ss := asMap(ib.Get("streamSettings"))
	ss.Set("network", "raw")
	if _, rl := ClientLinks(ib, c, "h", relays); len(rl) != 1 {
		t.Fatalf("raw inbound got %d links", len(rl))
	}
}

func TestDirectDLEncNone(t *testing.T) {
	ib := om("tag", "enc", "port", 42675, "protocol", "vless",
		"settings", om("clients", []any{om("id", "u", "email", "x")}, "decryption", "mlkem768x25519plus.native.600s.KEY"),
		"streamSettings", om("network", "xhttp", "security", "none", "xhttpSettings", om("path", "/de6376c4")))
	if !ddStreamOK(ib) {
		t.Fatal("enc+none should be ok")
	}
	c := asMap(asArr(path(ib, "settings", "clients"))[0])
	_, rl := ClientLinks(ib, c, "h", []Relay{{Address: "1.1.1.1", Name: "P", DD: &ddTarget{Addr: "2.2.2.2", Port: 8443}}})
	u, _ := url.Parse(rl[1])
	want := `{"downloadSettings":{"address":"2.2.2.2","port":8443,"network":"xhttp","security":"none","xhttpSettings":{"path":"/de6376c4"}}}`
	if got := u.Query().Get("extra"); got != want {
		t.Fatalf("extra %s", got)
	}
	asMap(ib.Get("settings")).Set("decryption", "none")
	if ddStreamOK(ib) {
		t.Fatal("plain none without encryption must not qualify")
	}
}

func TestDirectDLKeepsOpen(t *testing.T) {
	a := &App{store: &Store{dir: t.TempDir()}}
	root := NewOMap()
	root.Set("inbounds", []any{ddRealityInbound(), om("tag", "other", "port", 9000, "protocol", "vless")})
	use := map[string][]TunnelUse{"tester-vless-xhttp-reality-59295": {{Server: "m"}}, "other": {{Server: "m"}}}
	a.store.DirectDL = map[string]*DDConf{"tester-vless-xhttp-reality-59295": {On: true}}
	a.closeTunneled(root, use)
	ibs := asArr(root.Get("inbounds"))
	if got := asStr(asMap(ibs[0]).Get("listen")); got != "0.0.0.0" {
		t.Fatalf("dd inbound listen %q", got)
	}
	if got := asStr(asMap(ibs[1]).Get("listen")); got != "127.0.0.1" {
		t.Fatalf("other inbound listen %q", got)
	}
	a.store.DirectDL["tester-vless-xhttp-reality-59295"].On = false
	a.closeTunneled(root, use)
	if got := asStr(asMap(ibs[0]).Get("listen")); got != "127.0.0.1" {
		t.Fatalf("after off listen %q", got)
	}
	a.closeTunneled(root, map[string][]TunnelUse{})
	if v := asMap(ibs[0]).Get("listen"); v != nil {
		t.Fatalf("tunnel removed: listen %v (want original, none)", v)
	}
}

func TestAgentDDProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	agentDD([]ddProbe{{ID: "ok", Addr: "127.0.0.1", Port: port}, {ID: "bad", Addr: "127.0.0.1", Port: 1}})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if r := agentDDReport(); len(r) == 2 {
			if !r["ok"].OK || r["bad"].OK || r["bad"].Err == "" {
				t.Fatalf("results %+v", r)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no report")
}
