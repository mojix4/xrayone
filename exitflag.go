package main

// exitflag: every config in a subscription (and every link the panel shows)
// starts with the flag of the country its traffic leaves from:
//   - an inbound routed to a country exit (Psiphon, hide.me, Proton) or a
//     per-country extra config: that exit's country,
//   - an inbound on WARP: the country Cloudflare reports for WARP (cached
//     from the WARP probe), else the server's own country,
//   - a direct inbound: the server's own country (looked up once, cached).

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// flagEmoji turns a 2-letter country code into its flag ("uk" -> GB).
func flagEmoji(cc string) string {
	cc = strings.ToLower(strings.TrimSpace(cc))
	if cc == "uk" {
		cc = "gb"
	}
	if len(cc) != 2 || cc[0] < 'a' || cc[0] > 'z' || cc[1] < 'a' || cc[1] > 'z' {
		return ""
	}
	return string(rune(0x1F1E6+int(cc[0]-'a'))) + string(rune(0x1F1E6+int(cc[1]-'a')))
}

// hasFlagPrefix: the label already starts with a regional-indicator pair.
func hasFlagPrefix(s string) bool {
	r := []rune(s)
	return len(r) >= 2 && r[0] >= 0x1F1E6 && r[0] <= 0x1F1FF && r[1] >= 0x1F1E6 && r[1] <= 0x1F1FF
}

// linkExitCC is set by the App: the country (2 letters, any case) the
// traffic of client email on inbound tag leaves from, "" when unknown.
var linkExitCC func(tag, email string) string

func linkFlag(tag, email string) string {
	if linkExitCC == nil || isSystemTag(tag) { // tunnel parts keep their plain names
		return ""
	}
	return flagEmoji(linkExitCC(tag, email))
}

// ---- WARP country (from the probe's Cloudflare trace) ----

var warpLoc struct {
	sync.Mutex
	cc string
}

func setWarpLoc(cc string) {
	if len(strings.TrimSpace(cc)) != 2 {
		return
	}
	warpLoc.Lock()
	warpLoc.cc = strings.ToLower(strings.TrimSpace(cc))
	warpLoc.Unlock()
}

func getWarpLoc() string {
	warpLoc.Lock()
	defer warpLoc.Unlock()
	return warpLoc.cc
}

// ---- the server's own country ----

var serverLoc struct {
	sync.Mutex
	cc   string
	last time.Time
}

// serverCC: the server's country, looked up straight from this server
// (ipwho.is, Cloudflare trace as fallback), cached; a failed lookup is
// retried at most once a minute.
func serverCC() string {
	serverLoc.Lock()
	defer serverLoc.Unlock()
	if serverLoc.cc != "" || time.Since(serverLoc.last) < time.Minute {
		return serverLoc.cc
	}
	serverLoc.last = time.Now()
	serverLoc.cc = lookupOwnCC(4 * time.Second)
	return serverLoc.cc
}

func lookupOwnCC(to time.Duration) string {
	cl := &http.Client{Timeout: to, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	if resp, err := cl.Get("https://ipwho.is/"); err == nil {
		var j struct {
			CC string `json:"country_code"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&j)
		resp.Body.Close()
		if err == nil && len(j.CC) == 2 {
			return strings.ToLower(j.CC)
		}
	}
	if resp, err := cl.Get("https://www.cloudflare.com/cdn-cgi/trace"); err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		resp.Body.Close()
		for _, ln := range strings.Split(string(body), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(ln), "="); ok && k == "loc" && len(v) == 2 {
				return strings.ToLower(v)
			}
		}
	}
	return ""
}

// exitCCFor: see linkExitCC.
func (a *App) exitCCFor(tag, email string) string {
	if isExtraEmail(email) {
		_, id := extraBase(email)
		return ipsCCOf(id)
	}
	ps := a.store.ipsCopy()
	if id := ps.Routes[tag]; id != "" {
		return ipsCCOf(id)
	}
	if onWarpList(tag, a.store.warpCopy()) {
		if cc := getWarpLoc(); cc != "" {
			return cc
		}
	}
	return serverCC()
}
