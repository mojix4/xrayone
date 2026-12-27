package main

// Per-client daily usage: the traffic each client used per day, kept for
// the last 62 days in usage.json beside state.json. Fed by Enforce from the
// same counters that fill ClientMeta.Up/Down, shown as a bar chart in the
// client window of the panel and on the subscription page.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

const usageKeepDays = 62

type usageLog struct {
	mu   sync.Mutex
	path string
	Days map[string]map[string][2]int64 `json:"days"` // email -> "2006-01-02" -> up, down
	// Hours: the same per hour ("2006-01-02T15"), last 48 hours, for the
	// 24-hour chart of custom subscription pages (subtemplates.go)
	Hours map[string]map[string][2]int64 `json:"hours,omitempty"`
	dirty bool
	saved time.Time
}

func openUsageLog(dir string) *usageLog {
	u := &usageLog{path: filepath.Join(dir, "usage.json"), Days: map[string]map[string][2]int64{}}
	if b, err := os.ReadFile(u.path); err == nil {
		_ = json.Unmarshal(b, u)
		if u.Days == nil {
			u.Days = map[string]map[string][2]int64{}
		}
	}
	if u.Hours == nil {
		u.Hours = map[string]map[string][2]int64{}
	}
	return u
}

func (u *usageLog) add(email string, up, down int64, now time.Time) {
	if u == nil || email == "" || (up == 0 && down == 0) {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	day := now.Format("2006-01-02")
	m := u.Days[email]
	if m == nil {
		m = map[string][2]int64{}
		u.Days[email] = m
	}
	v, had := m[day]
	v[0] += up
	v[1] += down
	m[day] = v
	if !had { // a new day: drop days past the window
		cut := now.AddDate(0, 0, -usageKeepDays).Format("2006-01-02")
		for k := range m {
			if k < cut {
				delete(m, k)
			}
		}
	}
	if u.Hours == nil {
		u.Hours = map[string]map[string][2]int64{}
	}
	hr := now.Format("2006-01-02T15")
	hm := u.Hours[email]
	if hm == nil {
		hm = map[string][2]int64{}
		u.Hours[email] = hm
	}
	hv, hhad := hm[hr]
	hv[0] += up
	hv[1] += down
	hm[hr] = hv
	if !hhad {
		cut := now.Add(-48 * time.Hour).Format("2006-01-02T15")
		for k := range hm {
			if k < cut {
				delete(hm, k)
			}
		}
	}
	u.dirty = true
}

func (u *usageLog) rename(from, to string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if m, ok := u.Days[from]; ok {
		u.Days[to] = m
		delete(u.Days, from)
		u.dirty = true
	}
	if m, ok := u.Hours[from]; ok {
		u.Hours[to] = m
		delete(u.Hours, from)
		u.dirty = true
	}
}

func (u *usageLog) forget(email string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.Days[email]; ok {
		delete(u.Days, email)
		u.dirty = true
	}
	if _, ok := u.Hours[email]; ok {
		delete(u.Hours, email)
		u.dirty = true
	}
}

// save writes the file at most every 5 minutes unless force is set.
func (u *usageLog) save(force bool) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.dirty || (!force && time.Since(u.saved) < 5*time.Minute) {
		return
	}
	b, _ := json.Marshal(u)
	tmp := u.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil && os.Rename(tmp, u.path) == nil {
		u.dirty, u.saved = false, time.Now()
	}
}

type dayUse struct {
	Date string `json:"date"`
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

// last returns the last n days (oldest first, today last), zero days included.
func (u *usageLog) last(email string, n int, now time.Time) []dayUse {
	out := make([]dayUse, 0, n)
	if u == nil {
		return out
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	m := u.Days[email]
	for i := n - 1; i >= 0; i-- {
		d := now.AddDate(0, 0, -i).Format("2006-01-02")
		v := m[d]
		out = append(out, dayUse{Date: d, Up: v[0], Down: v[1]})
	}
	return out
}

// GET /api/users/daily?email=NAME&days=30
func (a *App) handleUserDaily(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	n, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if n <= 0 || n > usageKeepDays {
		n = 30
	}
	days := a.usage.last(email, n, time.Now())
	var sum int64
	for _, d := range days {
		sum += d.Up + d.Down
	}
	writeJSONResp(w, 200, map[string]any{"days": days, "total": sum})
}

// subDay is one bar of the subscription page chart.
type subDay struct {
	H     int    // bar height, percent of the busiest day
	Label string // day of month
	Tip   string // date and amount
}

func subChart(days []dayUse) (bars []subDay, any bool) {
	var max int64
	for _, d := range days {
		if t := d.Up + d.Down; t > max {
			max = t
		}
	}
	for _, d := range days {
		t := d.Up + d.Down
		h := 0
		if max > 0 && t > 0 {
			h = int(t * 100 / max)
			if h < 3 {
				h = 3
			}
		}
		lbl := ""
		if len(d.Date) == 10 {
			lbl = d.Date[8:]
		}
		bars = append(bars, subDay{H: h, Label: lbl, Tip: d.Date + " · " + humanBytes(t)})
	}
	return bars, max > 0
}

// usageNames lists clients that have usage (for tests and cleanup).
func (u *usageLog) names() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, 0, len(u.Days))
	for k := range u.Days {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// lastHours returns the last n hours (oldest first, the current hour last);
// Date holds "2006-01-02T15".
func (u *usageLog) lastHours(email string, n int, now time.Time) []dayUse {
	out := make([]dayUse, 0, n)
	if u == nil {
		return out
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	m := u.Hours[email]
	for i := n - 1; i >= 0; i-- {
		h := now.Add(-time.Duration(i) * time.Hour).Format("2006-01-02T15")
		v := m[h]
		out = append(out, dayUse{Date: h, Up: v[0], Down: v[1]})
	}
	return out
}

// firstDay is the oldest day with usage ("" if none).
func (u *usageLog) firstDay(email string) string {
	if u == nil {
		return ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	first := ""
	for d, v := range u.Days[email] {
		if (v[0] != 0 || v[1] != 0) && (first == "" || d < first) {
			first = d
		}
	}
	return first
}
