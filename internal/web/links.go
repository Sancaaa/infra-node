// From otherDashboard/kit (OD-36): edit it there, then run kitcheck -sync.

package web

// Copied from headnode server/links.go on 2026-12-04 and made generic (OD-34).

import (
	"database/sql"
	"net/http"
	"net/url"
	"strings"

	"infra-node/internal/store"
)

// Links to the other dashboards of this installation (OD-34, as headnode's D-90):
// one address each, the same for everybody, set by an admin in Settings. The
// server only stores them and hands them to the page in /api/me; it never
// calls them.

const maxLinkLen = 2048

// cleanDashboardURL checks an address that the page will put in an href. Only
// https: a `javascript:` address there would run in this tool's own page. ""
// is allowed and means none. The closing slash is dropped so that the page can
// add its own path.
func cleanDashboardURL(raw string) (string, bool) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", true
	}
	if len(raw) > maxLinkLen {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", false
	}
	return raw, true
}

// dashboardLinks reads the addresses that are set. A missing row is no link,
// so a new database has none.
func dashboardLinks(db *sql.DB) (map[string]string, error) {
	links := map[string]string{}
	for _, key := range otherDashboards {
		var v string
		err := db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return nil, err
		}
		links[key] = v
	}
	return links, nil
}

// saveLinks stores all addresses at once. Every key is required, so a form
// that sends only one cannot erase the others by mistake; an empty text hides
// that link.
func (s *Server) saveLinks(w http.ResponseWriter, r *http.Request, me store.User) {
	var req map[string]*string
	if !readJSON(w, r, &req) {
		return
	}
	const badAddress = "An address must start with https:// and have a host, nothing after it, at most 2048 characters."
	if len(req) != len(otherDashboards) {
		writeError(w, http.StatusBadRequest, "Every address is required; an empty text hides the link.")
		return
	}
	clean := map[string]string{}
	for _, key := range otherDashboards {
		v, ok := req[key]
		if !ok || v == nil {
			writeError(w, http.StatusBadRequest, "Every address is required; an empty text hides the link.")
			return
		}
		c, ok := cleanDashboardURL(*v)
		if !ok {
			writeError(w, http.StatusBadRequest, badAddress)
			return
		}
		clean[key] = c
	}

	// One transaction, so a failure cannot leave some addresses new and others old.
	tx, err := s.db.Begin()
	if err != nil {
		serverError(w, "save the dashboard links", err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range otherDashboards {
		if clean[key] == "" {
			_, err = tx.Exec(`DELETE FROM settings WHERE key = ?`, key)
		} else {
			_, err = tx.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, clean[key])
		}
		if err != nil {
			serverError(w, "save the dashboard links", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		serverError(w, "save the dashboard links", err)
		return
	}

	pairs := make([]string, 0, len(otherDashboards))
	for _, key := range otherDashboards {
		pairs = append(pairs, key+"="+clean[key])
	}
	s.record(r, me, "settings.links", "", store.ResultOK, strings.Join(pairs, " "))
	writeJSON(w, http.StatusOK, clean)
}
