package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPanelNewer(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"1.3.1", "v1.3.2", true},
		{"1.3.1", "v1.3.1", false},
		{"1.3.2", "v1.3.1", false},
		{"1.2.9", "v1.10.0", true},
		{"1.3.1", "", false},
	}
	for _, c := range cases {
		if got := panelNewer(c.cur, c.latest); got != c.want {
			t.Errorf("panelNewer(%q, %q) = %v, want %v", c.cur, c.latest, got, c.want)
		}
	}
}

func TestCutRunes(t *testing.T) {
	if got := cutRunes("سلام دنیا", 4); got != "سلام…" {
		t.Errorf("cutRunes = %q", got)
	}
	if got := cutRunes("abc", 10); got != "abc" {
		t.Errorf("cutRunes = %q", got)
	}
}

func TestPanelLatestCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.com/r","body":"` + strings.Repeat("x", panelNotesMax+50) + `"}`))
	}))
	defer srv.Close()
	old := panelReleaseAPI
	panelReleaseAPI = srv.URL
	panelRel.Lock()
	panelRel.At, panelRel.Tag, panelRel.Err = time.Time{}, "", ""
	panelRel.Unlock()
	defer func() {
		panelReleaseAPI = old
		panelRel.Lock()
		panelRel.At, panelRel.Tag, panelRel.Notes, panelRel.Err = time.Time{}, "", "", ""
		panelRel.Unlock()
	}()

	tag, notes, url, errStr := panelLatest(false)
	if tag != "v9.9.9" || url != "https://example.com/r" || errStr != "" {
		t.Fatalf("got %q %q %q", tag, url, errStr)
	}
	if n := len([]rune(notes)); n != panelNotesMax+1 {
		t.Errorf("notes not cut: %d runes", n)
	}
	panelLatest(false)
	if hits != 1 {
		t.Errorf("cache not used: %d requests", hits)
	}
	panelLatest(true)
	if hits != 2 {
		t.Errorf("now=1 did not ask again: %d requests", hits)
	}
}
