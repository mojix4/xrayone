package main

// Link options: client-side knobs (like SixSpeed tunes) that only change the
// share links and subscriptions of an inbound, never the Xray config. Empty
// fields keep the link exactly as before.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type LinkOpt struct {
	FP      string `json:"fp,omitempty"`      // uTLS fingerprint
	ALPN    string `json:"alpn,omitempty"`    // "h2", "http/1.1", "h3" or a comma list
	Mode    string `json:"mode,omitempty"`    // XHTTP mode
	MaxConn int    `json:"maxConn,omitempty"` // XHTTP xmux.maxConnections
}

func (o LinkOpt) empty() bool { return o == LinkOpt{} }

var linkFPs = []string{"chrome", "firefox", "safari", "edge", "ios", "android", "360", "qq", "random", "randomized"}
var linkModes = []string{"auto", "packet-up", "stream-up", "stream-one"}

func loHas(v string, l []string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// alpnFor: the ALPN values a client may offer on this network.
func alpnFor(network string) []string {
	switch network {
	case "ws", "httpupgrade":
		return []string{"http/1.1"}
	case "grpc":
		return []string{"h2"}
	case "xhttp", "splithttp":
		return []string{"h2", "http/1.1", "h3"}
	case "hysteria":
		return []string{"h3"}
	}
	return []string{"h2", "http/1.1"}
}

// cleanALPN keeps the values that work on this network and that the server
// itself accepts (srv: the inbound's own alpn list, empty = Xray's default
// h2,http/1.1). ok is false when none is left.
func cleanALPN(v, network, srv string) (string, bool) {
	allow := alpnFor(network)
	srvL := []string{"h2", "http/1.1"}
	if srv != "" {
		srvL = strings.Split(srv, ",")
	}
	var out []string
	for _, a := range strings.Split(v, ",") {
		a = strings.TrimSpace(a)
		if a != "" && loHas(a, allow) && loHas(a, srvL) && !loHas(a, out) {
			out = append(out, a)
		}
	}
	return strings.Join(out, ","), len(out) > 0
}

// fpWorks: fingerprints tested against a real Xray (26.12): REALITY fails
// the handshake with the others, gRPC with android and 360. A fingerprint
// that does not work here leaves the link's own one.
func fpWorks(fp, security, network string) bool {
	switch security {
	case "reality":
		return loHas(fp, []string{"chrome", "firefox", "safari"})
	case "tls":
		return network != "grpc" || !loHas(fp, []string{"android", "360"})
	}
	return false
}

// linkOptOf is set by the App: the options saved for an inbound tag.
var linkOptOf func(tag string) LinkOpt

// applyLinkOpt changes the stream params of one link; srvMode is the
// inbound's own XHTTP mode, relay is true when the link goes to another
// address (a CDN edge negotiates ALPN itself, so the server's list does not
// bind it). It returns the xmux part for "extra" (nil = none).
func applyLinkOpt(sp *streamParams, o LinkOpt, srvMode string, relay bool) *OMap {
	if o.FP != "" && fpWorks(o.FP, sp.security, sp.network) {
		sp.fp = o.FP
	}
	if o.ALPN != "" && sp.security == "tls" {
		srv := sp.alpn
		if relay {
			srv = "h2,http/1.1,h3"
		}
		if v, ok := cleanALPN(o.ALPN, sp.network, srv); ok {
			sp.alpn = v
		}
	}
	xh := sp.network == "xhttp" || sp.network == "splithttp"
	if xh && o.Mode != "" && (srvMode == "" || srvMode == "auto") {
		// a server pinned to one mode only takes that mode
		sp.mode = o.Mode
	}
	if xh && o.MaxConn > 0 {
		return om("maxConnections", o.MaxConn)
	}
	return nil
}

// mergeExtra puts xmux into an "extra" JSON (empty = a new one).
func mergeExtra(extra string, xmux *OMap) string {
	if xmux == nil {
		return extra
	}
	m := NewOMap()
	if extra != "" {
		if p, err := ParseOrdered([]byte(extra)); err == nil {
			if pm := asMap(p); pm != nil {
				m = pm
			}
		}
	}
	m.Set("xmux", xmux)
	b, _ := json.Marshal(m)
	return string(b)
}

func (s *Store) LinkOptOf(tag string) LinkOpt {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.LinkOpts[tag]
}

func validLinkOpt(o LinkOpt) error {
	if o.FP != "" && !loHas(o.FP, linkFPs) {
		return errors.New("unknown fingerprint")
	}
	if o.Mode != "" && !loHas(o.Mode, linkModes) {
		return errors.New("unknown XHTTP mode")
	}
	if o.ALPN != "" {
		if _, ok := cleanALPN(o.ALPN, "xhttp", "h2,http/1.1,h3"); !ok {
			return errors.New("unknown ALPN")
		}
	}
	if o.MaxConn < 0 || o.MaxConn > 128 {
		return errors.New("max connections must be 0 to 128")
	}
	return nil
}

// POST /api/linkopts {tags:[...], fp, alpn, mode, maxConn}; all empty clears.
func (a *App) handleLinkOpts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tags []string `json:"tags"`
		LinkOpt
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, 400, err)
		return
	}
	if len(body.Tags) == 0 {
		fail(w, 400, errors.New("at least one inbound is needed"))
		return
	}
	if err := validLinkOpt(body.LinkOpt); err != nil {
		fail(w, 400, err)
		return
	}
	s := a.store
	s.mu.Lock()
	if s.LinkOpts == nil {
		s.LinkOpts = map[string]LinkOpt{}
	}
	for _, t := range body.Tags {
		if body.empty() {
			delete(s.LinkOpts, t)
		} else {
			s.LinkOpts[t] = body.LinkOpt
		}
	}
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSONResp(w, 200, map[string]bool{"ok": true})
}

func xmuxQuery(q interface {
	Get(string) string
	Set(string, string)
}, xmux *OMap) {
	if xmux != nil {
		q.Set("extra", mergeExtra(q.Get("extra"), xmux))
	}
}
