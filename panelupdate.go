package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Updating the panel itself from the web panel. Every merge to main makes a
// new GitHub release (.github/workflows/auto-release.yml); the panel shows
// it next to its own version and installs it when the admin presses the
// button, with the same SHA256 check as "xray-one update".

// panelReleaseAPI is a variable so tests can point it at a local server.
var panelReleaseAPI = "https://api.github.com/repos/" + repo + "/releases/latest"

const (
	panelRelTTL    = 10 * time.Minute // a good answer is kept this long
	panelRelErrTTL = time.Minute      // a failed one only this long
	panelNotesMax  = 1500             // characters of release notes shown
)

var panelRel struct {
	sync.Mutex
	Tag, Notes, URL, Err string
	At                   time.Time
}

var panelUpd struct {
	sync.Mutex
	Running bool
	Err     string
	Started int64
}

type panelRelease struct {
	Tag  string `json:"tag_name"`
	Body string `json:"body"`
	URL  string `json:"html_url"`
}

func fetchPanelRelease() (panelRelease, error) {
	var rel panelRelease
	req, err := http.NewRequest("GET", panelReleaseAPI, nil)
	if err != nil {
		return rel, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "xray-one/"+version)
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return rel, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return rel, errors.New("GitHub answered " + resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return rel, err
	}
	if rel.Tag == "" {
		return rel, errors.New("GitHub sent no release tag")
	}
	return rel, nil
}

// panelLatest: the newest release, from the cache unless it is old or now
// is set.
func panelLatest(now bool) (tag, notes, url, errStr string) {
	panelRel.Lock()
	defer panelRel.Unlock()
	ttl := panelRelTTL
	if panelRel.Err != "" {
		ttl = panelRelErrTTL
	}
	if now || panelRel.At.IsZero() || time.Since(panelRel.At) > ttl {
		rel, err := fetchPanelRelease()
		panelRel.At = time.Now()
		if err != nil {
			panelRel.Err = err.Error() // keep the last good tag on screen
		} else {
			panelRel.Tag, panelRel.Notes, panelRel.URL, panelRel.Err = rel.Tag, cutRunes(strings.TrimSpace(rel.Body), panelNotesMax), rel.URL, ""
		}
	}
	return panelRel.Tag, panelRel.Notes, panelRel.URL, panelRel.Err
}

func cutRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// panelNewer: latest is a newer release than the running version.
func panelNewer(current, latest string) bool {
	return latest != "" && current != "" && versionLess(current, latest)
}

// GET /api/panel/version[?now=1]
func (a *App) handlePanelVersion(w http.ResponseWriter, r *http.Request) {
	tag, notes, url, errStr := panelLatest(r.URL.Query().Get("now") == "1")
	panelUpd.Lock()
	running, uerr := panelUpd.Running, panelUpd.Err
	panelUpd.Unlock()
	writeJSONResp(w, 200, map[string]any{
		"current": version, "latest": normVersion(tag), "tag": tag,
		"update": panelNewer(version, tag), "notes": notes, "url": url, "err": errStr,
		"updating": running, "updateErr": uerr,
	})
}

// POST /api/panel/update {force}: answer at once, then download the latest
// release, check its SHA256, swap the binary and restart the panel. The
// page waits for the panel to come back and reloads.
func (a *App) handlePanelUpdate(w http.ResponseWriter, r *http.Request) {
	var b struct{ Force bool }
	_ = json.NewDecoder(r.Body).Decode(&b)
	if !b.Force {
		tag, _, _, errStr := panelLatest(false)
		if tag != "" && !panelNewer(version, tag) {
			fail(w, 409, errors.New("the panel is already on the latest version ("+normVersion(tag)+")"))
			return
		}
		if tag == "" && errStr != "" {
			fail(w, 502, errors.New(errStr))
			return
		}
	}
	panelUpd.Lock()
	if panelUpd.Running {
		panelUpd.Unlock()
		fail(w, 409, errors.New("an update is already running"))
		return
	}
	panelUpd.Running, panelUpd.Err, panelUpd.Started = true, "", time.Now().Unix()
	panelUpd.Unlock()
	_, sysd := exec.LookPath("systemctl")
	writeJSONResp(w, 200, map[string]any{"ok": true, "restart": sysd == nil})
	go runPanelUpdate()
}

func runPanelUpdate() {
	time.Sleep(300 * time.Millisecond) // let the answer reach the browser
	log.Println("panel update: started from the web panel, current version", version)
	err := selfUpdateInstall()
	panelUpd.Lock()
	panelUpd.Running = false
	if err != nil {
		panelUpd.Err = err.Error()
	}
	panelUpd.Unlock()
	if err != nil {
		log.Println("panel update failed:", err)
		return
	}
	panelRel.Lock()
	panelRel.At = time.Time{} // ask GitHub again after the restart
	panelRel.Unlock()
	if _, err := exec.LookPath("systemctl"); err != nil {
		log.Println("panel update: installed; no systemctl, restart the panel by hand")
		return
	}
	log.Println("panel update: installed, restarting the panel")
	// --no-block: this process is part of the unit being restarted, so do
	// not wait for systemd to stop it
	if out, err := run(10*time.Second, "systemctl", "--no-block", "restart", "xray-one"); err != nil {
		log.Println("panel update: restart failed:", err, out)
		panelUpd.Lock()
		panelUpd.Err = "installed, but the restart failed: " + strings.TrimSpace(out+" "+err.Error())
		panelUpd.Unlock()
	}
}
