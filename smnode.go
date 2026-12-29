package main

// SubMaster node (v1.1.0). With a pairing code from SubMaster, this panel
// connects out to SubMaster (nodeproto.go) and lets it make clients for its
// own users on the inbounds the admin ticks here.
//
// What SubMaster can do here, and nothing more:
//   - see the ticked inbounds (tag, protocol, port, transport, security)
//   - add, change, pause and delete clients whose names start with "sm-",
//     only on the ticked inbounds; their expiry and GB limit are enforced by
//     this panel like any other client's
//   - read those clients' share links and usage
//
// Turning it off (or removing the code) cuts the link at once; the "sm-"
// clients stay and can be edited or deleted in the Clients tab as usual.
// Links SubMaster gets are the same ones a subscription here gives, so a
// tunneled inbound gives its middle-server links.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// SMNodeSettings is kept in state.json.
type SMNodeSettings struct {
	Code   string   `json:"code,omitempty"`   // pairing code (holds the key)
	On     bool     `json:"on,omitempty"`     // connect to SubMaster
	Shared []string `json:"shared,omitempty"` // inbound ids SubMaster may use
}

type smNodeStatus struct {
	Connected bool   `json:"connected"`
	LastOK    int64  `json:"lastOK"`
	LastErr   string `json:"lastErr,omitempty"`
	ErrAt     int64  `json:"errAt,omitempty"`
	LastCmd   string `json:"lastCmd,omitempty"`
	CmdAt     int64  `json:"cmdAt,omitempty"`
}

var smNode = struct {
	mu     sync.Mutex
	st     smNodeStatus
	wake   chan struct{}
	cancel context.CancelFunc // ends the poll in flight (settings changed)
	host   string             // public IP when no address is set, looked up once
	// what SubMaster already has (send lists only when they change)
	sentCode  string
	sentShape string
	sentAt    int64 // last full list
	usedAt    int64 // last usage update
	sentUse   map[string][2]int64
	want      bool
}{wake: make(chan struct{}, 1)}

func (s *Store) smNodeCopy() SMNodeSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.SMNode
	c.Shared = append([]string{}, s.SMNode.Shared...)
	return c
}

func smNodeKick() {
	select {
	case smNode.wake <- struct{}{}:
	default:
	}
}

func smNodeSet(f func(*smNodeStatus)) {
	smNode.mu.Lock()
	f(&smNode.st)
	smNode.mu.Unlock()
}

// smNodeLoop polls SubMaster while the link is on.
func (a *App) smNodeLoop() {
	results := []NodeResult{}
	backoff := 5 * time.Second
	var last *NodeCode // the code of the last good poll, to say goodbye with
	for {
		cfg := a.store.smNodeCopy()
		code, cerr := ParseNodeCode(cfg.Code)
		if !cfg.On || cerr != nil {
			if last != nil { // tell SubMaster at once, so it stops sending commands
				_, _ = a.smNodePoll(*last, results, true)
				last = nil
			}
			smNodeSet(func(s *smNodeStatus) { s.Connected = false })
			results = results[:0]
			<-smNode.wake
			continue
		}
		if last != nil && *last != code { // paired with another code: leave the old one
			_, _ = a.smNodePoll(*last, nil, true)
			last = nil
		}
		cmds, err := a.smNodePoll(code, results, false)
		results = results[:0]
		if err != nil {
			smNodeSet(func(s *smNodeStatus) { s.Connected, s.LastErr, s.ErrAt = false, err.Error(), time.Now().Unix() })
			select {
			case <-smNode.wake:
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Second
		c := code
		last = &c
		smNodeSet(func(s *smNodeStatus) { s.Connected, s.LastOK, s.LastErr = true, time.Now().Unix(), "" })
		for _, c := range cmds {
			res := a.smNodeRun(c)
			results = append(results, res)
			smNodeSet(func(s *smNodeStatus) {
				s.LastCmd, s.CmdAt = c.Op+" "+c.Email+map[bool]string{true: " ✓", false: " ✕ " + res.Error}[res.OK], time.Now().Unix()
			})
		}
	}
}

func (a *App) smNodePoll(code NodeCode, results []NodeResult, bye bool) ([]NodeCmd, error) {
	p := NodePoll{Proto: nodeProto, Nonce: randHex(12), App: "xray-one", Ver: version, Host: a.smNodeHost(),
		Results: results, Bye: bye}
	inb, cl := a.smNodeView()
	if inb == nil {
		inb = []NodeInbound{}
	}
	if cl == nil {
		cl = []NodeClient{}
	}
	// full lists when something besides usage changed, every 5 minutes, or
	// when SubMaster asks; usage that moved at most once a minute; else
	// nothing (the poll stays a few dozen bytes)
	shapeOf := func() string {
		x := make([]NodeClient, len(cl))
		copy(x, cl)
		for i := range x {
			x[i].Up, x[i].Down = 0, 0
		}
		j, _ := json.Marshal(struct {
			I []NodeInbound
			C []NodeClient
		}{inb, x})
		h := sha256.Sum256(j)
		return hex.EncodeToString(h[:])
	}
	shape := shapeOf()
	now := time.Now().Unix()
	smNode.mu.Lock()
	full := smNode.want || smNode.sentCode != code.ID || shape != smNode.sentShape || now-smNode.sentAt >= nodeFullEvery
	use := map[string][2]int64{}
	for _, c := range cl {
		use[c.Email] = [2]int64{c.Up, c.Down}
	}
	sendUse := false
	if full {
		p.Inbounds, p.Clients = inb, cl
	} else if now-smNode.usedAt >= 60 {
		moved := []NodeClient{}
		for _, c := range cl {
			if smNode.sentUse[c.Email] != use[c.Email] {
				moved = append(moved, c)
			}
		}
		if len(moved) > 0 {
			p.Clients, p.Partial, sendUse = moved, true, true
		}
	}
	smNode.mu.Unlock()
	cmds, want, err := a.smNodeSend(code, p)
	smNode.mu.Lock()
	if err != nil {
		smNode.sentShape = "" // send everything once SubMaster is back
	} else {
		smNode.want = want
		if full {
			smNode.sentCode, smNode.sentShape, smNode.sentAt = code.ID, shape, now
		}
		if full || sendUse {
			smNode.sentUse, smNode.usedAt = use, now
		}
	}
	smNode.mu.Unlock()
	return cmds, err
}

// smNodeSend: one sealed, signed poll and its checked answer.
func (a *App) smNodeSend(code NodeCode, p NodePoll) ([]NodeCmd, bool, error) {
	body := nodeSeal(code.Key, mustJSON(p))
	ctx, cancel := context.WithTimeout(context.Background(), (nodeHoldSecs+20)*time.Second)
	defer cancel()
	smNode.mu.Lock()
	smNode.cancel = cancel
	smNode.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, code.URL, bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	ts := nodeNow()
	req.Header.Set("Content-Type", nodeCType)
	req.Header.Set(nodeHdrID, code.ID)
	req.Header.Set(nodeHdrTs, ts)
	req.Header.Set(nodeHdrSig, nodeSign(code.Key, ts, body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("cannot reach SubMaster: %v", err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, nodeMaxBody))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode != 200 {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 200 || strings.Contains(msg, "<") {
			msg = ""
		}
		return nil, false, fmt.Errorf("SubMaster answered %d %s", resp.StatusCode, msg)
	}
	if err := nodeVerify(code.Key, resp.Header.Get(nodeHdrTs), resp.Header.Get(nodeHdrSig), out); err != nil {
		return nil, false, errors.New("SubMaster's answer failed the check: " + err.Error())
	}
	plain, err := nodeOpen(code.Key, out)
	var r NodeReply
	if err != nil || json.Unmarshal(plain, &r) != nil || r.Nonce != p.Nonce {
		return nil, false, errors.New("SubMaster's answer failed the check")
	}
	if r.Error != "" {
		return nil, false, errors.New(r.Error)
	}
	return r.Cmds, r.Want, nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// smNodeHost: the address links are built with (as on the subscription).
func (a *App) smNodeHost() string {
	if h := a.store.Cfg.PublicHost; h != "" {
		return h
	}
	if h := a.store.Cfg.Domain; h != "" {
		return h
	}
	smNode.mu.Lock()
	h := smNode.host
	smNode.mu.Unlock()
	if h == "" {
		if h = publicIP(); h != "" {
			smNode.mu.Lock()
			smNode.host = h
			smNode.mu.Unlock()
		}
	}
	return h
}

// smNodeView: the shared inbounds and the sm- clients, as SubMaster sees them.
func (a *App) smNodeView() ([]NodeInbound, []NodeClient) {
	ibs, cls := []NodeInbound{}, []NodeClient{}
	root, _, err := a.cfg.Load()
	if err != nil {
		return ibs, cls
	}
	shared := map[string]bool{}
	for _, id := range a.store.smNodeCopy().Shared {
		shared[id] = true
	}
	on := map[string][]string{}
	for i, v := range asArr(root.Get("inbounds")) {
		ib := asMap(v)
		if ib == nil {
			continue
		}
		id := inboundID(ib, i)
		for _, cv := range clientsOf(ib) {
			if e := asStr(asMap(cv).Get("email")); validNodeEmail(e) {
				on[e] = append(on[e], id)
			}
		}
		if !shared[id] || !a.smShareable(root, ib) {
			continue
		}
		n, s := streamInfo(ib)
		ibs = append(ibs, NodeInbound{ID: id, Tag: asStr(ib.Get("tag")), Protocol: asStr(ib.Get("protocol")),
			Port: asStr(ib.Get("port")), Network: n, Security: s, Tunneled: len(a.relaysFor(id)) > 0})
	}
	for _, m := range a.store.All() {
		if !validNodeEmail(m.Email) {
			continue
		}
		ids := on[m.Email]
		if m.Disabled {
			for id := range m.Saved {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		if ids == nil {
			ids = []string{}
		}
		cls = append(cls, NodeClient{Email: m.Email, Inbounds: ids, Up: m.Up, Down: m.Down, Limit: m.LimitBytes,
			Expiry: m.ExpiryUnix, Disabled: m.Disabled, Reason: m.Reason})
	}
	return ibs, cls
}

// smShareable: inbounds that can carry clients and are not XRay One's own.
func (a *App) smShareable(root, ib *OMap) bool {
	tag := asStr(ib.Get("tag"))
	atag := apiTag(root)
	return supportsClients(ib) && !isSystemTag(tag) && !(atag != "" && tag == atag)
}

// smNodeRun carries out one command, inside the limits above.
func (a *App) smNodeRun(c NodeCmd) NodeResult {
	res := NodeResult{ID: c.ID}
	err := a.smNodeDo(c, &res)
	if err != nil {
		res.Error = err.Error()
		log.Printf("SubMaster %s %s: %v", c.Op, c.Email, err)
	} else {
		res.OK = true
	}
	return res
}

func (a *App) smNodeDo(c NodeCmd, res *NodeResult) error {
	if !validNodeEmail(c.Email) {
		return errors.New("SubMaster may only use client names that start with sm-")
	}
	a.store.mu.Lock()
	_, known := a.store.Clients[c.Email]
	a.store.mu.Unlock()
	switch c.Op {
	case "ensure":
		root, _, err := a.cfg.Load()
		if err != nil {
			return err
		}
		shared := map[string]bool{}
		for _, id := range a.store.smNodeCopy().Shared {
			shared[id] = true
		}
		want := []string{}
		seen := map[string]bool{}
		for _, id := range c.Inbounds {
			ib, _ := findInbound(root, id)
			if ib == nil || !shared[id] || !a.smShareable(root, ib) {
				return errors.New("inbound not shared with SubMaster: " + id)
			}
			if !seen[id] {
				seen[id] = true
				want = append(want, id)
			}
		}
		if !known && emailInUse(root, c.Email) {
			// made by hand on an inbound (not through the panel): adopt it
			log.Printf("SubMaster takes over client %s", c.Email)
		}
		a.store.Update(c.Email, func(m *ClientMeta) {
			if c.Limit < 0 {
				c.Limit = 0
			}
			m.LimitBytes, m.ExpiryUnix, m.StartDays = c.Limit, c.Expiry, 0
			if m.Note == "" {
				m.Note = "SubMaster"
			}
		})
		a.store.smFolderAdopt()
		// only touch the Xray config when the inbound list really changes
		// (SubMaster sends ensure again when just the limits move)
		cur := map[string]bool{}
		for i, v := range asArr(root.Get("inbounds")) {
			ib := asMap(v)
			for _, cv := range clientsOf(ib) {
				if asStr(asMap(cv).Get("email")) == c.Email {
					cur[inboundID(ib, i)] = true
				}
			}
		}
		if mm := a.store.Meta(c.Email); mm.Disabled {
			for id := range mm.Saved {
				cur[id] = true
			}
		}
		same := len(cur) == len(want)
		for _, id := range want {
			same = same && cur[id]
		}
		if !same {
			if err := a.setUserInbounds(c.Email, want); err != nil {
				if !known {
					a.store.Forget(c.Email)
				}
				return err
			}
		}
		m := a.store.Meta(c.Email)
		now := time.Now().Unix()
		over := (m.ExpiryUnix > 0 && now > m.ExpiryUnix) || (m.LimitBytes > 0 && m.Up+m.Down >= m.LimitBytes)
		switch {
		case c.Disabled && !m.Disabled:
			a.disableClient(c.Email, "SubMaster")
		case !c.Disabled && m.Disabled && !over:
			if err := a.enableClient(c.Email); err != nil {
				return err
			}
		}
		return nil
	case "remove":
		if !known {
			return nil
		}
		if err := a.setUserInbounds(c.Email, nil); err != nil {
			return err
		}
		a.store.Forget(c.Email)
		a.usage.forget(c.Email)
		return nil
	case "links":
		if !known {
			return errors.New("no such client")
		}
		root, _, err := a.cfg.Load()
		if err != nil {
			return err
		}
		res.Links = a.userLinks(root, c.Email, a.smNodeHost())
		if res.Links == nil {
			res.Links = []string{}
		}
		return nil
	}
	return errors.New("unknown command " + c.Op)
}

// ---------- panel ----------

type smNodeInbound struct {
	ID       string `json:"id"`
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Port     string `json:"port"`
	Network  string `json:"network"`
	Security string `json:"security"`
	Shared   bool   `json:"shared"`
}

func (a *App) handleSMNodeGet(w http.ResponseWriter, r *http.Request) {
	cfg := a.store.smNodeCopy()
	shared := map[string]bool{}
	for _, id := range cfg.Shared {
		shared[id] = true
	}
	ibs := []smNodeInbound{}
	if root, _, err := a.cfg.Load(); err == nil {
		for i, v := range asArr(root.Get("inbounds")) {
			ib := asMap(v)
			if ib == nil || !a.smShareable(root, ib) {
				continue
			}
			id := inboundID(ib, i)
			n, s := streamInfo(ib)
			ibs = append(ibs, smNodeInbound{ID: id, Tag: asStr(ib.Get("tag")), Protocol: asStr(ib.Get("protocol")),
				Port: asStr(ib.Get("port")), Network: n, Security: s, Shared: shared[id]})
		}
	}
	smNode.mu.Lock()
	st := smNode.st
	smNode.mu.Unlock()
	target := ""
	if c, err := ParseNodeCode(cfg.Code); err == nil {
		target = c.URL
		if i := strings.Index(target, "://"); i >= 0 { // show only scheme://host:port
			if j := strings.Index(target[i+3:], "/"); j >= 0 {
				target = target[:i+3+j]
			}
		}
	}
	n := 0
	for _, m := range a.store.All() {
		if validNodeEmail(m.Email) {
			n++
		}
	}
	writeJSONResp(w, 200, map[string]any{"on": cfg.On, "paired": cfg.Code != "", "target": target, "status": st,
		"inbounds": ibs, "clients": n})
}

func (a *App) handleSMNodeSet(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Code   *string  `json:"code"`   // nil = unchanged, "" = forget
		On     *bool    `json:"on"`     // nil = unchanged
		Shared []string `json:"shared"` // nil = unchanged
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&b); err != nil {
		fail(w, 400, err)
		return
	}
	if b.Code != nil && *b.Code != "" {
		if _, err := ParseNodeCode(*b.Code); err != nil {
			fail(w, 400, err)
			return
		}
	}
	a.store.mu.Lock()
	if b.Code != nil {
		a.store.SMNode.Code = strings.TrimSpace(*b.Code)
		if a.store.SMNode.Code == "" {
			a.store.SMNode.On = false
		} else if b.On == nil {
			a.store.SMNode.On = true
		}
	}
	if b.On != nil {
		a.store.SMNode.On = *b.On && a.store.SMNode.Code != ""
	}
	if b.Shared != nil {
		a.store.SMNode.Shared = b.Shared
	}
	err := a.store.saveLocked()
	a.store.mu.Unlock()
	if err != nil {
		fail(w, 500, err)
		return
	}
	smNode.mu.Lock()
	smNode.st.LastErr = ""
	if smNode.cancel != nil {
		smNode.cancel()
	}
	smNode.mu.Unlock()
	smNodeKick()
	a.handleSMNodeGet(w, r)
}

// ---------- folder ----------

// smFolderID: the client folder SubMaster's clients go into. A fixed id, so a
// rename keeps it; it is made again when a client needs it.
const smFolderID = "submaster"

// smFolderAdopt puts every sm- client that is in no folder into the SubMaster
// folder. Clients the admin moved to another folder stay there.
func (s *Store) smFolderAdopt() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var todo []*ClientMeta
	for e, m := range s.Clients {
		if m != nil && m.Folder == "" && validNodeEmail(e) {
			todo = append(todo, m)
		}
	}
	if len(todo) == 0 {
		return
	}
	if !folderExists(s.ClFolders, smFolderID) {
		s.ClFolders = append(s.ClFolders, Folder{ID: smFolderID, Name: "SubMaster"})
	}
	for _, m := range todo {
		m.Folder = smFolderID
	}
	_ = s.saveLocked()
}
