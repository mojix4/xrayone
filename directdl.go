package main

// Direct download (XHTTP downloadSettings).
//
// A tunneled (or relayed) XHTTP inbound can hand its clients a second link:
// the upload still goes through the middle server, while the download comes
// straight from this server. The middle server then carries almost no
// download traffic. For that the inbound must be reachable from outside, so
// it keeps listening on 0.0.0.0 (not 127.0.0.1) and its port is opened in
// UFW. The middle servers check, over their heartbeat, that they can reach
// the download address; the result only shows in the panel (the extra link
// is never taken away when the check fails).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const agentDDVer = "1.1.1"

// DDConf: direct download of one inbound (state.json "directDL").
type DDConf struct {
	On      bool   `json:"on"`
	Addr    string `json:"addr,omitempty"`    // "" = this server's public IPv4
	Port    int    `json:"port,omitempty"`    // 0 = the inbound's own port
	UFW     bool   `json:"ufw,omitempty"`     // the panel opened the port in UFW
	UFWPort int    `json:"ufwPort,omitempty"` // the port it opened
}

// ddTarget: where a DirectDL link downloads from (Port 0 = inbound port).
type ddTarget struct {
	Addr string
	Port int
}

// ddProbe: a check the panel hands a middle server.
type ddProbe struct {
	ID   string `json:"id"`
	Addr string `json:"addr"`
	Port int    `json:"port"`
}

// ddResult: what the middle server found.
type ddResult struct {
	OK   bool   `json:"ok"`
	Ms   int    `json:"ms,omitempty"`
	Err  string `json:"err,omitempty"`
	At   int64  `json:"at"`
	Addr string `json:"addr,omitempty"` // addr:port it checked
}

func (s *Store) ddConf(id string) DDConf {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.DirectDL[id]; c != nil {
		return *c
	}
	return DDConf{}
}

// ddStreamOK: the inbound's transport can carry a download leg of its own.
func ddStreamOK(ib *OMap) bool {
	if ib == nil {
		return false
	}
	pr := asStr(ib.Get("protocol"))
	if pr != "vless" && pr != "trojan" {
		return false
	}
	network, security := streamInfo(ib)
	if network != "xhttp" && network != "splithttp" {
		return false
	}
	switch security {
	case "reality", "tls":
		return true
	case "", "none":
		d := pathStr(ib, "settings", "decryption")
		return pr == "vless" && d != "" && d != "none" // VLESS encryption
	}
	return false
}

// ddEligible: an XHTTP inbound that is tunneled or has a relay.
func (a *App) ddEligible(ib *OMap, id string) bool {
	if !ddStreamOK(ib) || isSystemTag(asStr(ib.Get("tag"))) {
		return false
	}
	if _, p := targetOf(ib); p == 0 {
		return false
	}
	_, _, tmap := a.store.TunnelsCopy()
	return len(tmap[id]) > 0 || len(a.store.RelaysOf(id)) > 0
}

// ---------- this server's public IPv4 ----------

var ddIP struct {
	mu   sync.Mutex
	ip   string
	at   time.Time
	busy bool
}

// ddSelfIP never blocks: it returns the cached address and looks it up again
// in the background when it is old.
func (a *App) ddSelfIP() string {
	if h := a.store.Cfg.PublicHost; h != "" {
		if ip := net.ParseIP(h); ip != nil && ip.To4() != nil {
			return h
		}
	}
	ddIP.mu.Lock()
	defer ddIP.mu.Unlock()
	if (ddIP.ip == "" || time.Since(ddIP.at) > 6*time.Hour) && !ddIP.busy {
		ddIP.busy = true
		go ddLookupIP()
	}
	return ddIP.ip
}

func ddLookupIP() {
	ip := lookupPublicIP("tcp4")
	ddIP.mu.Lock()
	if net.ParseIP(ip) != nil {
		ddIP.ip = ip
	}
	ddIP.at, ddIP.busy = time.Now(), false
	ddIP.mu.Unlock()
}

// ddFor: the download target of inbound id, nil when direct download is off.
func (a *App) ddFor(id string) *ddTarget {
	c := a.store.ddConf(id)
	if !c.On {
		return nil
	}
	addr := strings.TrimSpace(c.Addr)
	if addr == "" {
		addr = a.ddSelfIP()
	}
	if addr == "" {
		return nil
	}
	return &ddTarget{Addr: addr, Port: c.Port}
}

// ddExtra: the "extra" field of a DirectDL link.
func ddExtra(sp streamParams, t *ddTarget, port int) string {
	xs := om("path", orDefault(sp.path, "/"))
	if sp.host != "" {
		xs.Set("host", sp.host)
	}
	sec := orDefault(sp.security, "none")
	ds := om("address", t.Addr, "port", port, "network", "xhttp", "security", sec, "xhttpSettings", xs)
	switch sec {
	case "reality":
		rs := om("serverName", sp.sni, "publicKey", sp.pbk, "shortId", sp.sid, "fingerprint", orDefault(sp.fp, "chrome"))
		if sp.spx != "" {
			rs.Set("spiderX", sp.spx)
		}
		ds.Set("realitySettings", rs)
	case "tls":
		ts := om("serverName", sp.sni, "fingerprint", orDefault(sp.fp, "chrome"))
		if sp.alpn != "" {
			var al []any
			for _, x := range strings.Split(sp.alpn, ",") {
				al = append(al, x)
			}
			ts.Set("alpn", al)
		}
		ds.Set("tlsSettings", ts)
	}
	b, _ := json.Marshal(om("downloadSettings", ds))
	return string(b)
}

// ---------- listen address and firewall ----------

// ddAdopt (once, on the first start of this version): tunneled XHTTP inbounds
// that someone opened to the outside by hand (listen 0.0.0.0 although the
// panel had closed them) get direct download turned on, so the next config
// write keeps them open instead of closing them again.
func (a *App) ddAdopt() {
	if a.store.ddAdopted() {
		return
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		return // no config yet: try on the next start
	}
	_, _, tmap := a.store.TunnelsCopy()
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil {
			continue
		}
		id := inboundID(ib, i)
		l := asStr(ib.Get("listen"))
		_, closed := s.TunnelListen[id]
		if len(tmap[id]) > 0 && closed && (l == "" || l == "0.0.0.0" || l == "::") && ddStreamOK(ib) {
			if s.DirectDL == nil {
				s.DirectDL = map[string]*DDConf{}
			}
			if s.DirectDL[id] == nil {
				s.DirectDL[id] = &DDConf{On: true}
				fmt.Println("direct download: adopted open inbound", id)
			}
		}
	}
	s.DDAdopted = true
	_ = s.saveLocked()
}

func (s *Store) ddAdopted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.DDAdopted
}

func ufwActive() bool {
	if _, err := exec.LookPath("ufw"); err != nil {
		return false
	}
	out, err := run(10*time.Second, "ufw", "status")
	return err == nil && strings.Contains(out, "Status: active")
}

// ddSyncFirewall opens the port of each inbound with direct download on, and
// closes the rules the panel opened for inbounds that no longer need them.
func (a *App) ddSyncFirewall() {
	root, _, err := a.cfg.Load()
	if err != nil {
		return
	}
	want := map[string]int{}
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil {
			continue
		}
		id := inboundID(ib, i)
		if c := a.store.ddConf(id); c.On && a.ddEligible(ib, id) {
			_, p := targetOf(ib)
			want[id] = p
		}
	}
	active := ufwActive()
	s := a.store
	s.mu.Lock()
	type job struct {
		open bool
		port int
	}
	var jobs []job
	changed := false
	for id, c := range s.DirectDL {
		p := want[id]
		if c.UFW && c.UFWPort != p { // off, gone or moved: close what we opened
			jobs = append(jobs, job{false, c.UFWPort})
			c.UFW, c.UFWPort = false, 0
			changed = true
		}
		if p > 0 && !c.UFW && active {
			jobs = append(jobs, job{true, p})
			c.UFW, c.UFWPort = true, p
			changed = true
		}
		if !c.On && !c.UFW && c.Addr == "" && c.Port == 0 {
			delete(s.DirectDL, id)
			changed = true
		}
	}
	if changed {
		_ = s.saveLocked()
	}
	s.mu.Unlock()
	if !active {
		return
	}
	for _, j := range jobs {
		rule := strconv.Itoa(j.port) + "/tcp"
		if j.open {
			if out, err := run(20*time.Second, "ufw", "allow", rule, "comment", "xray-one direct download"); err != nil {
				fmt.Println("ufw allow", rule, "failed:", out)
			}
		} else if !a.ddPortStillNeeded(j.port, want) {
			_, _ = run(20*time.Second, "ufw", "--force", "delete", "allow", rule)
		}
	}
}

func (a *App) ddPortStillNeeded(port int, want map[string]int) bool {
	for _, p := range want {
		if p == port {
			return true
		}
	}
	return false
}

func (a *App) ddLoop() {
	time.Sleep(20 * time.Second)
	for {
		a.ddSelfIP()
		a.ddSyncFirewall()
		time.Sleep(time.Hour)
	}
}

// ---------- reachability (via the middle servers) ----------

// ddProbesFor: the download addresses middle server srv should check.
func (a *App) ddProbesFor(root *OMap, srv string) []ddProbe {
	if root == nil {
		return nil
	}
	_, _, tmap := a.store.TunnelsCopy()
	var out []ddProbe
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil {
			continue
		}
		id := inboundID(ib, i)
		mine := false
		for _, u := range tmap[id] {
			mine = mine || u.Server == srv
		}
		if !mine || !ddStreamOK(ib) {
			continue
		}
		if t := a.ddFor(id); t != nil {
			p := t.Port
			if p == 0 {
				_, p = targetOf(ib)
			}
			out = append(out, ddProbe{ID: id, Addr: t.Addr, Port: p})
		}
	}
	return out
}

type ddReachView struct {
	Server string `json:"server"`
	Name   string `json:"name"`
	State  string `json:"state"` // ok, bad, wait, old, offline
	Ms     int    `json:"ms,omitempty"`
	Err    string `json:"err,omitempty"`
	At     int64  `json:"at,omitempty"`
}

type ddView struct {
	On       bool          `json:"on"`
	Addr     string        `json:"addr,omitempty"`
	Port     int           `json:"port,omitempty"`
	EffAddr  string        `json:"effAddr,omitempty"`
	EffPort  int           `json:"effPort"`
	Security string        `json:"security"`
	UFW      bool          `json:"ufw,omitempty"`
	Reach    []ddReachView `json:"reach"`
}

// ddViewOf: what the inbound card shows (nil when the toggle does not apply).
func (a *App) ddViewOf(ib *OMap, id string) *ddView {
	c := a.store.ddConf(id)
	if !a.ddEligible(ib, id) && !c.On {
		return nil
	}
	_, sec := streamInfo(ib)
	_, p := targetOf(ib)
	v := &ddView{On: c.On, Addr: c.Addr, Port: c.Port, EffAddr: orDefault(strings.TrimSpace(c.Addr), a.ddSelfIP()), EffPort: p,
		Security: orDefault(sec, "none"), UFW: c.UFW, Reach: []ddReachView{}}
	if c.Port > 0 {
		v.EffPort = c.Port
	}
	if !c.On {
		return v
	}
	servers, _, tmap := a.store.TunnelsCopy()
	want := fmt.Sprintf("%s:%d", v.EffAddr, v.EffPort)
	now := time.Now()
	for _, u := range tmap[id] {
		for _, s := range servers {
			if s.ID != u.Server {
				continue
			}
			r := ddReachView{Server: s.ID, Name: orDefault(s.Name, "tunnel")}
			online := s.LastSeen > 0 && now.Sub(time.Unix(s.LastSeen, 0)) < onlineWindow
			res, ok := s.DDReach[id]
			switch {
			case !online:
				r.State = "offline"
			case versionLess(s.AgentVer, agentDDVer):
				r.State = "old"
			case !ok || res.Addr != want:
				r.State = "wait"
			case res.OK:
				r.State, r.Ms, r.At = "ok", res.Ms, res.At
			default:
				r.State, r.Err, r.At = "bad", res.Err, res.At
			}
			v.Reach = append(v.Reach, r)
		}
	}
	return v
}

// POST /api/inbounds/directdl {id, on, addr, port}
func (a *App) handleDirectDL(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID   string `json:"id"`
		On   bool   `json:"on"`
		Addr string `json:"addr"`
		Port any    `json:"port"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	root, _, err := a.cfg.Load()
	if err != nil {
		fail(w, 409, err)
		return
	}
	ib, _ := findInbound(root, b.ID)
	if ib == nil {
		fail(w, 404, errors.New("inbound not found"))
		return
	}
	if b.On && !a.ddEligible(ib, b.ID) {
		fail(w, 400, errors.New("direct download needs an XHTTP inbound (REALITY, TLS, or VLESS encryption) that is tunneled or has a relay"))
		return
	}
	addr := strings.TrimSpace(b.Addr)
	addr = strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "http://")
	addr = strings.Trim(addr, "[]/")
	if addr != "" && net.ParseIP(addr) == nil && !isDomain(addr) {
		fail(w, 400, errors.New("download address: enter an IP or a domain"))
		return
	}
	port := 0
	switch x := b.Port.(type) {
	case float64:
		port = int(x)
	case string:
		if s := strings.TrimSpace(x); s != "" {
			if port, err = strconv.Atoi(asciiDigits(s)); err != nil {
				fail(w, 400, errors.New("download port: enter a number"))
				return
			}
		}
	}
	if port < 0 || port > 65535 {
		fail(w, 400, errors.New("download port must be 1-65535"))
		return
	}
	s := a.store
	s.mu.Lock()
	if s.DirectDL == nil {
		s.DirectDL = map[string]*DDConf{}
	}
	c := s.DirectDL[b.ID]
	if c == nil {
		c = &DDConf{}
		s.DirectDL[b.ID] = c
	}
	c.On, c.Addr, c.Port = b.On, addr, port
	_ = s.saveLocked()
	s.mu.Unlock()
	// listen 0.0.0.0 while on, back to 127.0.0.1 (tunnel only) when off
	if err := a.cfg.Mutate(a.applyTunnelConfig); err != nil {
		fail(w, 400, err)
		return
	}
	a.ddSyncFirewall()
	_, _, tmap := a.store.TunnelsCopy()
	for _, u := range tmap[b.ID] {
		hub.Poke(u.Server) // check the new address soon
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "ufw": ufwActive()})
}

// ---------- agent side ----------

var ddAgent struct {
	mu   sync.Mutex
	want []ddProbe
	res  map[string]ddResult
	kick chan struct{}
	run  bool
}

// agentDD takes the panel's list of download addresses and checks them every
// minute from here (a plain TCP connect, not through any tunnel).
func agentDD(list []ddProbe) {
	ddAgent.mu.Lock()
	defer ddAgent.mu.Unlock()
	same := len(list) == len(ddAgent.want)
	for i := 0; same && i < len(list); i++ {
		same = list[i] == ddAgent.want[i]
	}
	ddAgent.want = list
	if !ddAgent.run && len(list) > 0 {
		ddAgent.run = true
		ddAgent.kick = make(chan struct{}, 1)
		go agentDDLoop()
	}
	if !same && ddAgent.kick != nil {
		select {
		case ddAgent.kick <- struct{}{}:
		default:
		}
	}
}

func agentDDLoop() {
	for {
		ddAgent.mu.Lock()
		list := append([]ddProbe{}, ddAgent.want...)
		kick := ddAgent.kick
		ddAgent.mu.Unlock()
		res := map[string]ddResult{}
		for _, p := range list {
			hp := net.JoinHostPort(p.Addr, strconv.Itoa(p.Port))
			r := ddResult{At: time.Now().Unix(), Addr: fmt.Sprintf("%s:%d", p.Addr, p.Port)}
			ok := false
			var lastErr error
			for try := 0; try < 2 && !ok; try++ {
				t0 := time.Now()
				c, err := net.DialTimeout("tcp", hp, 5*time.Second)
				if err == nil {
					c.Close()
					ok, r.Ms = true, int(time.Since(t0)/time.Millisecond)
				} else {
					lastErr = err
				}
			}
			r.OK = ok
			if !ok && lastErr != nil {
				r.Err = trimTo(lastErr.Error(), 160)
			}
			res[p.ID] = r
		}
		ddAgent.mu.Lock()
		ddAgent.res = res
		ddAgent.mu.Unlock()
		select {
		case <-kick:
		case <-time.After(time.Minute):
		}
	}
}

func agentDDReport() map[string]ddResult {
	ddAgent.mu.Lock()
	defer ddAgent.mu.Unlock()
	if len(ddAgent.res) == 0 {
		return nil
	}
	out := map[string]ddResult{}
	for _, p := range ddAgent.want {
		if r, ok := ddAgent.res[p.ID]; ok {
			out[p.ID] = r
		}
	}
	return out
}
