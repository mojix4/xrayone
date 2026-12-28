package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const tmplSample = `<!doctype html><html><head><title>t</title>
<script>var LIB = 1; // </not a script end
</script></head><body><b>{{XO_USERNAME}}</b> <a href="{{XO_SUB_URL}}">x</a>
<script>
/* settings */
const SUB_INFO = {
  username:   "demo",   // name
  startDate:  "2026-12-07",
  expireDate: "2027-01-05",
  totalGB: 20,
  usedGB: 9.10,
  subUrl: "https://example.com/x#demo",
  supportUrl: "https://t.me/mysupport"   // support {not a brace}
};
const TRAFFIC = {
  "24h": { total: "۸٫۵", unit: "GB", bars: [35,22] },
  "7d":  { total: "1", unit: "GB", bars: [1,2,3] }
};
const DOWNLOADS = [ { os:"windows", label:"} ] tricky", links:[{name:"a", url:"https://x/y"}] } ];
const CONFIGS = [
  "vless://a@b:1#x]",
  ` + "`[Interface]\nPrivateKey = ${'k' + \"}\"}\n`" + `
];
var J = {{XO_JSON}};
</script></body></html>`

func testSub() xoSub {
	exp := "2027-02-01"
	days := 12
	return xoSub{Username: "ali", Status: "active", Active: true, StartDate: "2026-12-20", ExpireDate: &exp, DaysLeft: &days,
		TotalGB: 30, UsedGB: 1.5, LeftGB: 28.5, SubURL: "https://p.example.com/sub/tok123",
		Configs: []string{"vless://u@h:443#n1", "[Interface]\nPrivateKey = abc=\n"}, Links: []string{}, SubURLs: []string{}, Unblock: []xoUnblock{},
		Traffic: map[string]xoTraffic{"24h": xoSeries(make([]int64, 24), nil), "7d": xoSeries([]int64{0, 1, 2, 3, 4, 5, gib}, nil), "30d": xoSeries(make([]int64, 30), nil)}}
}

// constValue pulls the JSON a const was set to.
func constValue(t *testing.T, doc, name string) string {
	t.Helper()
	re := regexp.MustCompile(`const ` + name + ` = `)
	loc := re.FindStringIndex(doc)
	if loc == nil {
		t.Fatalf("%s not found", name)
	}
	e := jsValueEnd(doc[loc[1]:])
	if e < 0 {
		t.Fatalf("%s value not delimited", name)
	}
	return doc[loc[1] : loc[1]+e]
}

func TestRenderSubTemplateConsts(t *testing.T) {
	out := string(renderSubTemplate([]byte(tmplSample), testSub()))
	var info map[string]any
	if err := json.Unmarshal([]byte(constValue(t, out, "SUB_INFO")), &info); err != nil {
		t.Fatal(err)
	}
	if info["username"] != "ali" || info["expireDate"] != "2027-02-01" || info["totalGB"] != 30.0 || info["usedGB"] != 1.5 ||
		info["subUrl"] != "https://p.example.com/sub/tok123" || info["supportUrl"] != "https://t.me/mysupport" || info["startDate"] != "2026-12-20" {
		t.Fatalf("SUB_INFO %v", info)
	}
	var tr map[string]xoTraffic
	if err := json.Unmarshal([]byte(constValue(t, out, "TRAFFIC")), &tr); err != nil {
		t.Fatal(err)
	}
	if len(tr["24h"].Bars) != 24 || len(tr["7d"].Bars) != 7 || len(tr["30d"].Bars) != 30 || tr["7d"].Bars[6] != 100 || tr["7d"].Total != "1" {
		t.Fatalf("TRAFFIC %+v", tr)
	}
	var cf []string
	if err := json.Unmarshal([]byte(constValue(t, out, "CONFIGS")), &cf); err != nil {
		t.Fatal(err)
	}
	if len(cf) != 2 || cf[0] != "vless://u@h:443#n1" || !strings.HasPrefix(cf[1], "[Interface]") {
		t.Fatalf("CONFIGS %q", cf)
	}
	if !strings.Contains(out, `const DOWNLOADS = [ { os:"windows", label:"} ] tricky", links:[{name:"a", url:"https://x/y"}] } ];`) {
		t.Fatal("DOWNLOADS changed")
	}
	if !strings.Contains(out, "<b>ali</b>") || !strings.Contains(out, `href="https://p.example.com/sub/tok123"`) {
		t.Fatal("placeholders")
	}
	if !strings.Contains(out, "var J = {\"username\":\"ali\"") {
		t.Fatal("XO_JSON placeholder")
	}
	// bootstrap before the first script
	i, j := strings.Index(out, "window.XO_SUB="), strings.Index(out, "var LIB")
	if i < 0 || i > j {
		t.Fatal("XO_SUB not before the first script")
	}
}

func TestRenderSubTemplateSupportSetting(t *testing.T) {
	d := testSub()
	d.SupportURL = "https://t.me/panel"
	out := string(renderSubTemplate([]byte(tmplSample), d))
	var info map[string]any
	_ = json.Unmarshal([]byte(constValue(t, out, "SUB_INFO")), &info)
	if info["supportUrl"] != "https://t.me/panel" {
		t.Fatalf("support %v", info["supportUrl"])
	}
}

func TestRenderSubTemplateEscaping(t *testing.T) {
	d := testSub()
	d.Username = "x</script><script>alert(1)</script>\u2028<!--"
	d.Configs = []string{"vless://a@b:1#</ScRiPt><img src=x onerror=alert(2)>"}
	out := string(renderSubTemplate([]byte(tmplSample), d))
	low := strings.ToLower(out)
	if n, want := strings.Count(low, "</script"), strings.Count(strings.ToLower(tmplSample), "</script")+2; n != want { // + boot + storage shim
		t.Fatalf("</script count %d, want %d", n, want)
	}
	for _, r := range scriptRanges(out) {
		if sc := out[r[0]:r[1]]; strings.Contains(sc, "\u2028") || strings.Contains(sc, "<!--") || strings.Contains(sc, "<img src=x") {
			t.Fatal("unsafe characters leaked into a script")
		}
	}
	if strings.Contains(out, "<img src=x") {
		t.Fatal("markup leaked")
	}
	if !strings.Contains(out, "<b>x&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("html placeholder not escaped")
	}
	// the JSON still decodes to the same name
	var info map[string]any
	_ = json.Unmarshal([]byte(constValue(t, out, "SUB_INFO")), &info)
	if info["username"] != d.Username {
		t.Fatalf("round trip %q", info["username"])
	}
}

func TestRenderSubTemplateNoConsts(t *testing.T) {
	tpl := "<html><head><title>a</title></head><body><p>{{XO_USERNAME}}</p></body></html>"
	out := string(renderSubTemplate([]byte(tpl), testSub()))
	if !strings.Contains(out, "<script>window.XO_SUB={") || !strings.Contains(out, "<p>ali</p>") || strings.Index(out, "window.XO_SUB") > strings.Index(out, "</head>") {
		t.Fatal(out)
	}
	// a const that cannot be delimited is left alone
	bad := "<html><body><script>const SUB_INFO = {a: \"unterminated\n};</script></body></html>"
	out = string(renderSubTemplate([]byte(bad), testSub()))
	if !strings.Contains(out, "const SUB_INFO = {a: \"unterminated\n};") {
		t.Fatal("broken const changed")
	}
	// a const outside <script> is not touched
	txt := "<html><body><pre>const CONFIGS = [1]</pre></body></html>"
	if out := string(renderSubTemplate([]byte(txt), testSub())); !strings.Contains(out, "<pre>const CONFIGS = [1]</pre>") {
		t.Fatal("text changed")
	}
}

func TestRenderNullsForUnlimited(t *testing.T) {
	d := testSub()
	d.ExpireDate, d.DaysLeft, d.NoExpiry, d.Unlimited, d.TotalGB, d.LeftGB = nil, nil, true, true, 0, 0
	out := string(renderSubTemplate([]byte(tmplSample), d))
	var info map[string]any
	_ = json.Unmarshal([]byte(constValue(t, out, "SUB_INFO")), &info)
	if v, ok := info["expireDate"]; !ok || v != nil || info["unlimited"] != true || info["totalGB"] != 0.0 {
		t.Fatalf("%v", info)
	}
}

func TestJSValueEnd(t *testing.T) {
	for in, want := range map[string]int{
		`{a:1}x`:                5,
		`[1,[2],{b:"]"}] ;`:     15,
		"{a:`x${ {b:1}.b }y`}z": 20,
		`{a:'\'}'} `:            9,
		"{/* } */a:1 // }\n}":   18,
		`{a:"x}`:                -1,
		`{a:1]`:                 -1,
	} {
		if got := jsValueEnd(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

func TestCheckSubTemplate(t *testing.T) {
	ok := []byte("<!DOCTYPE html><html><body>x</body></html>")
	if err := checkSubTemplate(ok); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{nil, []byte("   "), []byte("just text"), []byte("<html>\x00</html>"), []byte("<html>\xff\xfe</html>"),
		append([]byte("<html><body>"), make([]byte, subTmplMax)...)} {
		if checkSubTemplate(b) == nil {
			t.Fatalf("accepted %q", b[:min(len(b), 20)])
		}
	}
}

func TestSubTemplateStoreAndFallback(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{store: s}
	tp, err := s.AddSubTemplate("  قالب   من ", []byte(tmplSample))
	if err != nil || tp.Name != "قالب من" || !subTmplIDRe.MatchString(tp.ID) {
		t.Fatal(tp, err)
	}
	if _, err := s.AddSubTemplate("قالب من", []byte(tmplSample)); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "subtemplates", tp.ID+".html")); err != nil {
		t.Fatal(err)
	}
	s.Update("u1", func(m *ClientMeta) {})
	s.Update("u2", func(m *ClientMeta) { m.SubTemplate = tp.ID })
	s.Update("u3", func(m *ClientMeta) { m.SubTemplate = "x1m" })
	s.Update("u4", func(m *ClientMeta) { m.SubTemplate = "classic" })
	for _, c := range []string{"", "classic", "x1", "x1v", "x1m", tp.ID} {
		if !s.validSubChoice(c) {
			t.Fatal("rejected", c)
		}
	}
	for _, c := range []string{"t_000000", "../x", "x2", "t_" + strings.Repeat("a", 40)} {
		if s.validSubChoice(c) {
			t.Fatal("accepted", c)
		}
	}
	pick := func(e string) (string, bool) {
		p, b := a.subPageFor(s.Meta(e))
		return p, b != nil
	}
	// global default: u1 built-in default, u2 custom, u3 its palette, u4 classic
	if p, c := pick("u1"); p != "" || c {
		t.Fatal("u1", p, c)
	}
	if _, c := pick("u2"); !c {
		t.Fatal("u2 not custom")
	}
	if p, c := pick("u3"); p != "x1m" || c {
		t.Fatal("u3", p)
	}
	// global = the custom template: u1 follows, u3/u4 keep their own
	s.Cfg.SubTheme = tp.ID
	if _, c := pick("u1"); !c {
		t.Fatal("u1 does not follow global")
	}
	if p, c := pick("u4"); p != "" || c {
		t.Fatal("u4 classic", p, c)
	}
	// file broken on disk: everyone falls back (u2 -> global (same, broken) -> default)
	_ = os.WriteFile(filepath.Join(dir, "subtemplates", tp.ID+".html"), []byte("garbage"), 0o600)
	if p, c := pick("u2"); p != "" || c {
		t.Fatal("broken template served", p, c)
	}
	_ = os.WriteFile(filepath.Join(dir, "subtemplates", tp.ID+".html"), []byte(tmplSample), 0o600)
	// user choice missing but global is a palette: falls back to global
	s.Cfg.SubTheme = "x1v"
	s.Update("u5", func(m *ClientMeta) { m.SubTemplate = "t_deadbeef00" })
	if p, c := pick("u5"); p != "x1v" || c {
		t.Fatal("u5", p, c)
	}
	// delete: users reset to Default, global reset when it used it
	s.Cfg.SubTheme = tp.ID
	reset, err := s.DeleteSubTemplate(tp.ID)
	if err != nil || len(reset) != 1 || reset[0] != "u2" {
		t.Fatal(reset, err)
	}
	if s.Meta("u2").SubTemplate != "" || s.Meta("u3").SubTemplate != "x1m" || s.Cfg.SubTheme != "" {
		t.Fatal("not reset")
	}
	if _, err := os.Stat(filepath.Join(dir, "subtemplates", tp.ID+".html")); !os.IsNotExist(err) {
		t.Fatal("file kept")
	}
	if _, c := pick("u2"); c {
		t.Fatal("deleted template served")
	}
	// survives a reopen
	tp2, _ := s.AddSubTemplate("b", []byte(tmplSample))
	s2, _ := OpenStore(dir)
	if l := s2.SubTemplatesCopy(); len(l) != 1 || l[0].ID != tp2.ID {
		t.Fatal(l)
	}
}

func TestXoSubFor(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenStore(dir)
	a := &App{store: s, usage: openUsageLog(dir)}
	s.Cfg.SubBase = "https://sub.example.com"
	now := time.Now()
	a.usage.add("ali", 100, 2*gib, now)
	m := &ClientMeta{Email: "ali", SubToken: "tok", LimitBytes: 10 * gib, Down: 2 * gib, Up: 100, ExpiryUnix: now.Add(36 * time.Hour).Unix(), Created: now.Unix()}
	r := httptest.NewRequest("GET", "/sub/tok", nil)
	d := a.xoSubFor(r, m, []string{"vless://x@y:1#a", "wireguard://cHJpdg%3D%3D@1.2.3.4:51820?publickey=pub&address=10.0.0.2/32#wg"})
	if d.Status != "active" || d.TotalGB != 10 || d.UsedGB != 2 || d.LeftGB != 8 || d.Unlimited || d.DaysLeft == nil || *d.DaysLeft != 2 ||
		d.SubURL != "https://sub.example.com/sub/tok" || len(d.Configs) != 2 || !strings.HasPrefix(d.Configs[1], "[Interface]") || d.StartDate != now.Format("2006-01-02") {
		t.Fatalf("%+v", d)
	}
	if b := d.Traffic["24h"].Bars; len(b) != 24 || b[23] != 100 {
		t.Fatalf("24h %v", b)
	}
	if b := d.Traffic["30d"].Bars; len(b) != 30 || b[29] != 100 {
		t.Fatalf("30d %v", b)
	}
	// expired, disabled: no configs (as the built-in page), status expired
	m.Disabled, m.Reason, m.ExpiryUnix = true, "expired", now.Add(-time.Hour).Unix()
	d = a.xoSubFor(r, m, nil)
	if d.Status != "expired" || d.Active || len(d.Configs) != 0 || *d.DaysLeft != 0 {
		t.Fatalf("%+v", d)
	}
	// unlimited, no expiry
	m2 := &ClientMeta{Email: "bob", SubToken: "t2"}
	d = a.xoSubFor(r, m2, nil)
	if !d.Unlimited || !d.NoExpiry || d.ExpireDate != nil || d.DaysLeft != nil || d.TotalGB != 0 {
		t.Fatalf("%+v", d)
	}
	b, _ := json.Marshal(d)
	if !strings.Contains(string(b), `"expireDate":null`) || !strings.Contains(string(b), `"configs":[]`) {
		t.Fatal(string(b))
	}
}

// A custom template never runs in the panel's origin: the live page and the
// preview both carry the sandbox, without allow-same-origin.
func TestSubTemplateSandboxed(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenStore(dir)
	a := &App{store: s, usage: openUsageLog(dir)}
	m := &ClientMeta{Email: "ali", SubToken: "tok"}
	w := httptest.NewRecorder()
	a.serveCustomSubPage(w, httptest.NewRequest("GET", "/sub/tok", nil), m, nil, []byte(tmplSample))
	for _, csp := range []string{w.Header().Get("Content-Security-Policy"), subTmplCSP + "; " + subTmplSandbox} {
		if !strings.Contains(csp, "; sandbox allow-scripts") || strings.Contains(csp, "allow-same-origin") || strings.Contains(csp, "allow-top-navigation ") {
			t.Fatal(csp)
		}
	}
	body := w.Body.String()
	if !strings.Contains(body, "window.XO_SUB=") || strings.Index(body, subStorageShim) > strings.Index(body, "window.XO_SUB=") {
		t.Fatal("template not rendered, or storage shim not first")
	}
}
