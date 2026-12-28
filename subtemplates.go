package main

// Custom subscription page templates: the admin uploads an HTML file and
// picks it (globally in Settings, or per client) instead of a built-in page.
// Only the browser page of /sub/{token} changes; VPN apps keep getting the
// plain list. Files live in <data>/subtemplates/<id>.html, their names in
// state.json (Store.SubTemplates).
//
// Contract for template authors (also shown in the panel):
//   - window.XO_SUB is defined before the template's first <script> (JSON,
//     see xoSub below).
//   - {{XO_JSON}} anywhere is replaced by the same JSON (use it inside a
//     <script>); {{XO_USERNAME}}, {{XO_SUB_URL}}, {{XO_STATUS}},
//     {{XO_EXPIRE}}, {{XO_DAYS_LEFT}}, {{XO_USED_GB}}, {{XO_TOTAL_GB}},
//     {{XO_LEFT_GB}} are replaced by HTML-escaped text.
//   - `const SUB_INFO = {...}`, `const TRAFFIC = {...}` and
//     `const CONFIGS = [...]` (also let/var) inside a <script> get their value
//     replaced with the client's real data; anything else (DOWNLOADS, ...)
//     stays as the author wrote it.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const subTmplMax = 512 << 10

// SubTemplate is one uploaded page.
type SubTemplate struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Size  int    `json:"size"`
	Added int64  `json:"added"`
}

var subTmplIDRe = regexp.MustCompile(`^t_[0-9a-f]{6,32}$`)

// subBuiltins are the built-in pages a client can be set to ("classic" is
// the default palette, which the global setting stores as "").
var subBuiltins = []string{"classic", "x1", "x1v", "x1m"}

func (s *Store) subTmplPath(id string) string {
	return filepath.Join(s.dir, "subtemplates", id+".html")
}

func (s *Store) SubTemplatesCopy() []SubTemplate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]SubTemplate{}, s.SubTemplates...)
}

func (s *Store) subTmplKnown(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.SubTemplates {
		if t.ID == id {
			return true
		}
	}
	return false
}

var reHTMLDoc = regexp.MustCompile(`(?i)<(!doctype\s+html|html[\s>]|head[\s>]|body[\s>])`)

// checkSubTemplate: UTF-8 HTML text of at most 512 KB.
func checkSubTemplate(b []byte) error {
	switch {
	case len(bytes.TrimSpace(b)) == 0:
		return errors.New("the file is empty")
	case len(b) > subTmplMax:
		return fmt.Errorf("the file is larger than %d KB", subTmplMax>>10)
	case !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0:
		return errors.New("the file is not UTF-8 text")
	case !reHTMLDoc.Match(b):
		return errors.New("the file does not look like an HTML page (no <html>, <head> or <body>)")
	}
	return nil
}

func cleanTmplName(n string) string {
	n = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, n)
	n = strings.Join(strings.Fields(n), " ")
	if utf8.RuneCountInString(n) > 64 {
		n = string([]rune(n)[:64])
	}
	return n
}

// AddSubTemplate stores a new template.
func (s *Store) AddSubTemplate(name string, body []byte) (SubTemplate, error) {
	name = cleanTmplName(name)
	if name == "" {
		return SubTemplate{}, errors.New("give the template a name")
	}
	if err := checkSubTemplate(body); err != nil {
		return SubTemplate{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.SubTemplates {
		if strings.EqualFold(t.Name, name) {
			return SubTemplate{}, errors.New("a template with this name already exists")
		}
	}
	if len(s.SubTemplates) >= 50 {
		return SubTemplate{}, errors.New("at most 50 templates")
	}
	t := SubTemplate{ID: "t_" + randHex(6), Name: name, Size: len(body), Added: time.Now().Unix()}
	p := s.subTmplPath(t.ID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return SubTemplate{}, err
	}
	if err := writeAtomic(p, body); err != nil {
		return SubTemplate{}, err
	}
	s.SubTemplates = append(s.SubTemplates, t)
	if err := s.saveLocked(); err != nil {
		_ = os.Remove(p)
		s.SubTemplates = s.SubTemplates[:len(s.SubTemplates)-1]
		return SubTemplate{}, err
	}
	return t, nil
}

// DeleteSubTemplate removes a template; clients that used it go back to
// Default (the global setting), and a global setting that used it goes back
// to the built-in default page. It returns the clients that were reset.
func (s *Store) DeleteSubTemplate(id string) ([]string, error) {
	s.mu.Lock()
	idx := -1
	for i, t := range s.SubTemplates {
		if t.ID == id {
			idx = i
		}
	}
	if idx < 0 {
		s.mu.Unlock()
		return nil, errors.New("template not found")
	}
	s.SubTemplates = append(s.SubTemplates[:idx:idx], s.SubTemplates[idx+1:]...)
	var reset []string
	for _, m := range s.Clients {
		if m.SubTemplate == id {
			m.SubTemplate = ""
			reset = append(reset, m.Email)
		}
	}
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	_ = os.Remove(s.subTmplPath(id))
	if s.Cfg.SubTheme == id {
		s.Cfg.SubTheme = ""
		if err := s.SaveCfg(); err != nil {
			return reset, err
		}
	}
	sort.Strings(reset)
	return reset, nil
}

// subTemplateHTML reads a template that is still listed and still valid.
func (s *Store) subTemplateHTML(id string) ([]byte, bool) {
	if !subTmplIDRe.MatchString(id) || !s.subTmplKnown(id) {
		return nil, false
	}
	b, err := os.ReadFile(s.subTmplPath(id))
	if err != nil || checkSubTemplate(b) != nil {
		return nil, false
	}
	return b, true
}

// validSubChoice: a client's page choice ("" = follow the global setting).
func (s *Store) validSubChoice(c string) bool {
	if c == "" || c == "classic" || subThemes[c] {
		return true
	}
	return subTmplIDRe.MatchString(c) && s.subTmplKnown(c)
}

// subPageFor picks the page a client gets: the client's own choice, else
// the global setting, else the built-in default. A custom template that is
// gone or broken falls through to the next step.
func (a *App) subPageFor(m *ClientMeta) (pal string, custom []byte) {
	for _, c := range []string{m.SubTemplate, a.store.Cfg.SubTheme} {
		switch {
		case c == "":
		case c == "classic":
			return "", nil
		case subThemes[c]:
			return c, nil
		default:
			if b, ok := a.store.subTemplateHTML(c); ok {
				return "", b
			}
		}
	}
	return "", nil
}

// ---------- the data a template gets ----------

type xoTraffic struct {
	Total   string   `json:"total"` // in GB, as text ("8.5")
	TotalGB float64  `json:"totalGB"`
	Unit    string   `json:"unit"`
	Bars    []int    `json:"bars"`  // percent of the busiest bar, oldest first
	Bytes   []int64  `json:"bytes"` // the same bars in bytes
	Labels  []string `json:"labels"`
}

type xoUnblock struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	Link string `json:"link"`
}

type xoSub struct {
	Username   string               `json:"username"`
	Status     string               `json:"status"` // active | expired | traffic | paused
	Active     bool                 `json:"active"`
	StartDate  string               `json:"startDate"`  // YYYY-MM-DD, "" = not known
	ExpireDate *string              `json:"expireDate"` // YYYY-MM-DD, null = never
	ExpireUnix int64                `json:"expireUnix"` // 0 = never
	NoExpiry   bool                 `json:"noExpiry"`
	WaitDays   float64              `json:"waitDays"` // >0: validity starts at the first connection
	DaysLeft   *int                 `json:"daysLeft"` // null = never expires
	Unlimited  bool                 `json:"unlimited"`
	TotalGB    float64              `json:"totalGB"` // 0 = unlimited
	UsedGB     float64              `json:"usedGB"`
	LeftGB     float64              `json:"leftGB"` // 0 when unlimited
	UsedPct    int                  `json:"usedPct"`
	TotalBytes int64                `json:"totalBytes"`
	UsedBytes  int64                `json:"usedBytes"`
	LeftBytes  int64                `json:"leftBytes"`
	UpBytes    int64                `json:"upBytes"`
	DownBytes  int64                `json:"downBytes"`
	ResetDate  *string              `json:"resetDate"` // next monthly traffic reset, null = none
	SubURL     string               `json:"subUrl"`
	SubURLs    []string             `json:"subUrls"` // other addresses of the same subscription
	SupportURL string               `json:"supportUrl,omitempty"`
	Configs    []string             `json:"configs"` // links + WireGuard .conf texts
	Links      []string             `json:"links"`   // the raw links (wireguard:// as is)
	Traffic    map[string]xoTraffic `json:"traffic"` // "24h", "7d", "30d"
	Unblock    []xoUnblock          `json:"unblock"`
	Now        int64                `json:"now"`
}

const gib = 1024 * 1024 * 1024

func round2(f float64) float64 { return math.Round(f*100) / 100 }

func gbText(b int64) string {
	g := float64(b) / gib
	if g >= 10 {
		return strconv.FormatFloat(math.Round(g*10)/10, 'f', -1, 64)
	}
	return strconv.FormatFloat(round2(g), 'f', -1, 64)
}

func xoSeries(vals []int64, labels []string) xoTraffic {
	var max, sum int64
	for _, v := range vals {
		sum += v
		if v > max {
			max = v
		}
	}
	t := xoTraffic{Total: gbText(sum), TotalGB: round2(float64(sum) / gib), Unit: "GB", Bytes: vals, Labels: labels, Bars: make([]int, len(vals))}
	for i, v := range vals {
		if max > 0 && v > 0 {
			h := int(v * 100 / max)
			if h < 3 {
				h = 3
			}
			t.Bars[i] = h
		}
	}
	return t
}

func (a *App) xoTrafficOf(email string, now time.Time) map[string]xoTraffic {
	out := map[string]xoTraffic{}
	hs := a.usage.lastHours(email, 24, now)
	v, l := make([]int64, len(hs)), make([]string, len(hs))
	for i, h := range hs {
		v[i], l[i] = h.Up+h.Down, h.Date
	}
	out["24h"] = xoSeries(v, l)
	for _, n := range []int{7, 30} {
		ds := a.usage.last(email, n, now)
		v, l := make([]int64, len(ds)), make([]string, len(ds))
		for i, d := range ds {
			v[i], l[i] = d.Up+d.Down, d.Date
		}
		out[strconv.Itoa(n)+"d"] = xoSeries(v, l)
	}
	return out
}

// xoSubFor builds the data for a client; it shows what the built-in page
// shows (a disabled client gets no configs, as links is empty then).
func (a *App) xoSubFor(r *http.Request, m *ClientMeta, links []string) xoSub {
	now := time.Now()
	d := xoSub{Username: m.Email, Now: now.Unix(), Configs: []string{}, Links: []string{}, SubURLs: []string{}, Unblock: []xoUnblock{},
		SupportURL: a.store.Cfg.SubSupport}
	switch {
	case !m.Disabled:
		d.Status, d.Active = "active", true
	case m.Reason == "expired" || m.Reason == "traffic":
		d.Status = m.Reason
	default:
		d.Status = "paused"
	}
	used := m.Up + m.Down
	d.UsedBytes, d.UpBytes, d.DownBytes = used, m.Up, m.Down
	d.UsedGB = round2(float64(used) / gib)
	if m.LimitBytes > 0 {
		left := m.LimitBytes - used
		if left < 0 {
			left = 0
		}
		d.TotalBytes, d.LeftBytes = m.LimitBytes, left
		d.TotalGB, d.LeftGB = round2(float64(m.LimitBytes)/gib), round2(float64(left)/gib)
		d.UsedPct = int(math.Min(100, math.Round(float64(used)*100/float64(m.LimitBytes))))
	} else {
		d.Unlimited = true
	}
	if m.ExpiryUnix > 0 {
		t := time.Unix(m.ExpiryUnix, 0)
		s := t.Format("2006-01-02")
		d.ExpireDate, d.ExpireUnix = &s, m.ExpiryUnix
		n := int(math.Ceil(time.Until(t).Hours() / 24))
		if n < 0 {
			n = 0
		}
		d.DaysLeft = &n
	} else {
		d.NoExpiry = true
		d.WaitDays = m.StartDays
	}
	switch {
	case m.Started > 0:
		d.StartDate = time.Unix(m.Started, 0).Format("2006-01-02")
	case m.Created > 0:
		d.StartDate = time.Unix(m.Created, 0).Format("2006-01-02")
	default:
		d.StartDate = a.usage.firstDay(m.Email)
	}
	if m.Monthly && m.ResetAt > 0 {
		s := time.Unix(m.ResetAt, 0).Format("2006-01-02")
		d.ResetDate = &s
	}
	d.SubURL = a.subPublicURL(m.SubToken)
	if b := a.subBaseFor(r); b != "" {
		d.SubURL = b + "/sub/" + m.SubToken
	}
	for _, u := range a.subAllURLs(m.SubToken) {
		if u != d.SubURL {
			d.SubURLs = append(d.SubURLs, u)
		}
	}
	for _, l := range links {
		d.Links = append(d.Links, l)
		if strings.HasPrefix(l, "wireguard://") {
			if _, _, c := wgConfFromLink(l); c != "" {
				d.Configs = append(d.Configs, c)
			}
			continue
		}
		d.Configs = append(d.Configs, l)
	}
	if !m.Disabled {
		for _, e := range a.sniEntries() {
			n := e.Name
			if n == "main" {
				n = ""
			}
			d.Unblock = append(d.Unblock, xoUnblock{Name: n, IP: e.IP, Link: "http://" + e.IP + "/xo-act/" + sniKey(m.SubToken)})
		}
	}
	d.Traffic = a.xoTrafficOf(m.Email, now)
	return d
}

// ---------- rendering ----------

// scriptJSON is JSON that is safe inside a <script> element: no "<" (so no
// "</script>" or "<!--"), no U+2028/U+2029 (json.Marshal escapes those, and
// < > & as \u003c \u003e \u0026).
func scriptJSON(v any) string {
	b, _ := json.Marshal(v)
	s := string(b)
	s = strings.ReplaceAll(s, "<", `\u003c`) // already done by Marshal; kept explicit
	s = strings.ReplaceAll(s, "\u2028", `\u2028`)
	s = strings.ReplaceAll(s, "\u2029", `\u2029`)
	return s
}

var (
	reScriptOpen = regexp.MustCompile(`(?i)<script\b`)
	reHeadClose  = regexp.MustCompile(`(?i)</head\s*>`)
	reBodyOpen   = regexp.MustCompile(`(?i)<body\b[^>]*>`)
	reSupportURL = regexp.MustCompile(`(?:^|[{,\s])["']?supportUrl["']?\s*:\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`]*`" + `)`)
)

// scriptRanges returns the [start,end) byte ranges of the contents of every
// <script>...</script> element.
func scriptRanges(doc string) [][2]int {
	var out [][2]int
	low := strings.ToLower(doc)
	i := 0
	for {
		j := strings.Index(low[i:], "<script")
		if j < 0 {
			return out
		}
		j += i
		gt := strings.IndexByte(low[j:], '>')
		if gt < 0 {
			return out
		}
		start := j + gt + 1
		end := strings.Index(low[start:], "</script")
		if end < 0 {
			return append(out, [2]int{start, len(doc)})
		}
		out = append(out, [2]int{start, start + end})
		i = start + end
	}
}

// jsValueEnd: s[0] is '{' or '['; returns the index just after the matching
// bracket, skipping strings, template literals and comments (-1 if none).
func jsValueEnd(s string) int {
	var stack []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '{', '[', '(':
			stack = append(stack, c)
		case '}', ']', ')':
			if len(stack) == 0 {
				return -1
			}
			want := map[byte]byte{'}': '{', ']': '[', ')': '('}[c]
			if stack[len(stack)-1] != want {
				return -1
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + 1
			}
		case '"', '\'':
			k := i + 1
			for ; k < len(s) && s[k] != c; k++ {
				if s[k] == '\\' {
					k++
				} else if s[k] == '\n' {
					return -1
				}
			}
			if k >= len(s) {
				return -1
			}
			i = k
		case '`':
			k := skipTemplate(s, i+1)
			if k < 0 {
				return -1
			}
			i = k
		case '/':
			if i+1 < len(s) && s[i+1] == '/' {
				k := strings.IndexByte(s[i:], '\n')
				if k < 0 {
					return -1
				}
				i += k
			} else if i+1 < len(s) && s[i+1] == '*' {
				k := strings.Index(s[i+2:], "*/")
				if k < 0 {
					return -1
				}
				i += k + 3
			}
		}
	}
	return -1
}

// skipTemplate: s[i:] is inside a `template literal`; returns the index of
// its closing backtick.
func skipTemplate(s string, i int) int {
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '`':
			return i
		case '$':
			if i+1 < len(s) && s[i+1] == '{' {
				e := jsValueEnd(s[i+1:])
				if e < 0 {
					return -1
				}
				i += e
			}
		}
	}
	return -1
}

// replaceJSConst replaces the value of `const NAME = {...}` / `[...]` (also
// let / var) found inside a <script>. ok is false when it is not there or its
// value cannot be delimited; doc is then returned unchanged.
func replaceJSConst(doc, name string, value func(old string) string) (string, bool) {
	re := regexp.MustCompile(`\b(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*=\s*`)
	for _, r := range scriptRanges(doc) {
		body := doc[r[0]:r[1]]
		loc := re.FindStringIndex(body)
		if loc == nil {
			continue
		}
		vs := loc[1]
		if vs >= len(body) || (body[vs] != '{' && body[vs] != '[') {
			return doc, false
		}
		e := jsValueEnd(body[vs:])
		if e < 0 {
			return doc, false
		}
		abs := r[0] + vs
		return doc[:abs] + value(doc[abs:abs+e]) + doc[abs+e:], true
	}
	return doc, false
}

// jsStringValue reads a JS string literal (as matched by reSupportURL).
func jsStringValue(lit string) string {
	if len(lit) < 2 {
		return ""
	}
	if lit[0] == '`' {
		return lit[1 : len(lit)-1]
	}
	if lit[0] == '\'' {
		lit = `"` + strings.ReplaceAll(strings.ReplaceAll(lit[1:len(lit)-1], `\'`, `'`), `"`, `\"`) + `"`
	}
	var s string
	if json.Unmarshal([]byte(lit), &s) != nil {
		return ""
	}
	return s
}

// renderSubTemplate fills a custom template with a client's data.
func renderSubTemplate(tpl []byte, d xoSub) []byte {
	doc := string(tpl)
	full := scriptJSON(d)
	exp := ""
	if d.ExpireDate != nil {
		exp = *d.ExpireDate
	}
	days := ""
	if d.DaysLeft != nil {
		days = strconv.Itoa(*d.DaysLeft)
	}
	ph := []string{"{{XO_JSON}}", full}
	for _, kv := range [][2]string{{"{{XO_USERNAME}}", d.Username}, {"{{XO_SUB_URL}}", d.SubURL}, {"{{XO_STATUS}}", d.Status},
		{"{{XO_EXPIRE}}", exp}, {"{{XO_DAYS_LEFT}}", days},
		{"{{XO_USED_GB}}", strconv.FormatFloat(d.UsedGB, 'f', -1, 64)},
		{"{{XO_TOTAL_GB}}", strconv.FormatFloat(d.TotalGB, 'f', -1, 64)},
		{"{{XO_LEFT_GB}}", strconv.FormatFloat(d.LeftGB, 'f', -1, 64)}} {
		ph = append(ph, kv[0], html.EscapeString(kv[1]))
	}
	doc = strings.NewReplacer(ph...).Replace(doc)

	doc, _ = replaceJSConst(doc, "SUB_INFO", func(old string) string {
		sup := d.SupportURL
		if sup == "" {
			if m := reSupportURL.FindStringSubmatch(old); m != nil {
				sup = jsStringValue(m[1])
			}
		}
		return scriptJSON(map[string]any{
			"username": d.Username, "startDate": d.StartDate, "expireDate": d.ExpireDate,
			"totalGB": d.TotalGB, "usedGB": d.UsedGB, "leftGB": d.LeftGB, "subUrl": d.SubURL, "supportUrl": sup,
			"status": d.Status, "unlimited": d.Unlimited, "noExpiry": d.NoExpiry, "daysLeft": d.DaysLeft,
		})
	})
	doc, _ = replaceJSConst(doc, "TRAFFIC", func(string) string { return scriptJSON(d.Traffic) })
	doc, _ = replaceJSConst(doc, "CONFIGS", func(string) string { return scriptJSON(d.Configs) })

	boot := subStorageShim + `<script>window.XO_SUB=` + full + `;</script>`
	if loc := reScriptOpen.FindStringIndex(doc); loc != nil {
		return []byte(doc[:loc[0]] + boot + doc[loc[0]:])
	}
	if loc := reHeadClose.FindStringIndex(doc); loc != nil {
		return []byte(doc[:loc[0]] + boot + doc[loc[0]:])
	}
	if loc := reBodyOpen.FindStringIndex(doc); loc != nil {
		return []byte(doc[:loc[1]] + boot + doc[loc[1]:])
	}
	return []byte(boot + doc)
}

// subTmplCSP: templates may use inline scripts/styles and load styles, fonts
// and images over https; scripts and fetch/XHR stay on this server. Nothing
// may frame them or post forms elsewhere.
//
// subTmplSandbox runs every custom template (the live page and the panel's
// preview alike) in a unique opaque origin: its scripts work, but they never
// share the panel's origin, so they cannot use an admin's panel session or
// read the panel's storage even when the page is opened on the panel address.
const subTmplSandbox = "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-modals allow-downloads"

// subStorageShim: in the sandbox the browser refuses localStorage and
// sessionStorage; a template that saves a theme or language there gets an
// in-memory stand-in instead of an error that would stop its script.
const subStorageShim = `<script>try{window.localStorage.getItem("x")}catch(e){(function(){function S(){var d={};return{getItem:function(k){return Object.prototype.hasOwnProperty.call(d,k)?d[k]:null},setItem:function(k,v){d[k]=String(v)},removeItem:function(k){delete d[k]},clear:function(){d={}},key:function(i){var k=Object.keys(d);return i<k.length?k[i]:null},get length(){return Object.keys(d).length}}}try{Object.defineProperty(window,"localStorage",{value:S(),configurable:true});Object.defineProperty(window,"sessionStorage",{value:S(),configurable:true})}catch(_){}})()}</script>`

const subTmplCSP = "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https:; img-src 'self' https: data: blob:; font-src 'self' https: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

func (a *App) serveCustomSubPage(w http.ResponseWriter, r *http.Request, m *ClientMeta, links []string, tpl []byte) {
	out := renderSubTemplate(tpl, a.xoSubFor(r, m, links))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", subTmplCSP+"; "+subTmplSandbox)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write(out)
}

// ---------- panel API ----------

// GET /api/subtemplates
func (a *App) handleSubTmplList(w http.ResponseWriter, r *http.Request) {
	writeJSONResp(w, 200, map[string]any{"builtins": subBuiltins, "custom": a.store.SubTemplatesCopy(), "maxKB": subTmplMax >> 10})
}

// POST /api/subtemplates {name, html}
func (a *App) handleSubTmplAdd(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4*subTmplMax)
	var body struct {
		Name string `json:"name"`
		HTML string `json:"html"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		fail(w, 400, fmt.Errorf("could not read the upload (at most %d KB): %v", subTmplMax>>10, err))
		return
	}
	t, err := a.store.AddSubTemplate(body.Name, []byte(body.HTML))
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSONResp(w, 200, t)
}

// POST /api/subtemplates/delete {id}
func (a *App) handleSubTmplDel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	reset, err := a.store.DeleteSubTemplate(body.ID)
	if err != nil {
		fail(w, 400, err)
		return
	}
	writeJSONResp(w, 200, map[string]any{"ok": true, "reset": reset})
}

// GET /api/subtemplates/file?id= : the uploaded file as it was.
func (a *App) handleSubTmplFile(w http.ResponseWriter, r *http.Request) {
	b, ok := a.store.subTemplateHTML(r.URL.Query().Get("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="template.html"`)
	_, _ = w.Write(b)
}

// GET /api/subtemplates/preview?id=&email= : the template filled with a
// client's data (or sample data), sandboxed so its scripts cannot use the
// panel session.
func (a *App) handleSubTmplPreview(w http.ResponseWriter, r *http.Request) {
	b, ok := a.store.subTemplateHTML(r.URL.Query().Get("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	var d xoSub
	if e := r.URL.Query().Get("email"); e != "" && a.store.hasClient(e) {
		m := a.store.Meta(e)
		var links []string
		if root, _, err := a.cfg.Load(); err == nil && !m.Disabled {
			links = a.userLinks(root, m.Email, a.subLinkHost(r))
		}
		d = a.xoSubFor(r, m, links)
	} else {
		exp := time.Now().AddDate(0, 0, 20).Format("2006-01-02")
		days := 20
		d = xoSub{Username: "sample", Status: "active", Active: true, StartDate: time.Now().AddDate(0, 0, -10).Format("2006-01-02"),
			ExpireDate: &exp, DaysLeft: &days, TotalGB: 50, UsedGB: 12.5, LeftGB: 37.5, UsedPct: 25,
			TotalBytes: 50 * gib, UsedBytes: 25 * gib / 2, LeftBytes: 75 * gib / 2, SubURL: a.subPublicURL("sample"),
			Configs: []string{"vless://00000000-0000-0000-0000-000000000000@example.com:443?security=reality&type=tcp#sample"},
			Links:   []string{}, SubURLs: []string{}, Unblock: []xoUnblock{}, Now: time.Now().Unix(), SupportURL: a.store.Cfg.SubSupport,
			Traffic: map[string]xoTraffic{"24h": xoSeries(make([]int64, 24), nil), "7d": xoSeries(make([]int64, 7), nil), "30d": xoSeries(make([]int64, 30), nil)}}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", subTmplCSP+"; "+subTmplSandbox)
	_, _ = w.Write(renderSubTemplate(b, d))
}

func (s *Store) hasClient(email string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.Clients[email]
	return ok
}

// badSubChoice answers 400 when a client's page choice is not one we know.
func (a *App) badSubChoice(w http.ResponseWriter, c *string) bool {
	if c == nil || a.store.validSubChoice(strings.TrimSpace(*c)) {
		return false
	}
	fail(w, 400, fmt.Errorf("unknown subscription page template %q", *c))
	return true
}
