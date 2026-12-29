package main

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestFlagEmoji(t *testing.T) {
	for in, want := range map[string]string{"jp": "🇯🇵", "CA": "🇨🇦", "uk": "🇬🇧", "us": "🇺🇸", "": "", "x": "", "1a": ""} {
		if g := flagEmoji(in); g != want {
			t.Errorf("flagEmoji(%q)=%q want %q", in, g, want)
		}
	}
	if !hasFlagPrefix("🇯🇵 a") || hasFlagPrefix("ab") {
		t.Fatal("hasFlagPrefix")
	}
}

func TestLinkFlagPrefix(t *testing.T) {
	old := linkExitCC
	defer func() { linkExitCC = old }()
	linkExitCC = func(tag, email string) string {
		if tag == "a" {
			return "jp"
		}
		return "us"
	}
	ib := om("tag", "a", "protocol", "vless", "port", 443, "settings", om("clients", []any{}))
	l := ClientLink(ib, om("id", "00000000-0000-0000-0000-000000000000", "email", "ali"), "example.com")
	if !strings.HasSuffix(l, "#"+urlPathEsc("🇯🇵 ali-a")) {
		t.Fatalf("link %s", l)
	}
	// extra config keeps a single flag, first
	l = ClientLink(ib, om("id", "x", "email", "ali~pv-jp", "_label", ipsExtraLabel("ali", "pv-jp")), "example.com")
	if strings.Count(l, urlPathEsc("🇯🇵")) != 1 {
		t.Fatalf("extra link %s", l)
	}
}

func TestPvCleanHelper(t *testing.T) {
	bad := `{"log":{},"dns":{"tag":"pv-dns"},"api":{"tag":"api"},"stats":{},"inbounds":[{"tag":"pv-in","port":42103},{"tag":"xo-tunnel","port":2083},{"tag":"api","port":10085}],
"outbounds":[{"tag":"pv-wg"},{"tag":"pv-block"},{"tag":"xo-direct"},{"tag":"xo-dt-wgv"}],
"routing":{"rules":[{"inboundTag":["pv-dns"],"outboundTag":"pv-wg"},{"inboundTag":["pv-in"],"outboundTag":"pv-wg"},{"network":"tcp,udp","outboundTag":"pv-block"},{"inboundTag":["xo-tunnel"],"outboundTag":"xo-direct"}]}}`
	out, ch, err := pvCleanHelper([]byte(bad))
	if err != nil || !ch {
		t.Fatal(err, ch)
	}
	var c map[string]any
	_ = json.Unmarshal(out, &c)
	if len(c["inbounds"].([]any)) != 1 || len(c["outbounds"].([]any)) != 2 || len(c["routing"].(map[string]any)["rules"].([]any)) != 3 || c["api"] != nil {
		t.Fatalf("%s", out)
	}
	good := pvHelperConfig(&pvCountry{CC: "ch", Key: "k", PeerPub: "p", EntryIP: "1.2.3.4"}, 42102)
	if _, ch, _ := pvCleanHelper(good); ch {
		t.Fatal("clean config changed")
	}
}

func TestHelperNeverMainCore(t *testing.T) {
	if _, ok := parseXrayProc([]string{"/usr/local/bin/xray", "run", "-c", "/etc/xray-one/proton/xray-jp.json"}, "xo-proton-jp"); ok {
		t.Fatal("proton helper picked as main core")
	}
	if _, ok := parseXrayProc([]string{"/usr/local/bin/xray", "run", "-c", "/etc/xray-one/proton/xray-jp.json"}, ""); ok {
		t.Fatal("proton helper config picked as main core")
	}
	if f, ok := parseXrayProc([]string{"/usr/local/bin/xray", "run", "-config", "/usr/local/etc/xray/config.json"}, "xray"); !ok || f.cfg == "" {
		t.Fatal("main core not found")
	}
	if (Core{Service: "xo-proton-jp", ConfigPath: "/etc/xray-one/proton/xray-jp.json"}).notHelper() == nil {
		t.Fatal("notHelper")
	}
}

func urlPathEsc(s string) string { return url.PathEscape(s) }
