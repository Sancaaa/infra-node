package web

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"infra-node/internal/store"
)

var telegramBotTokenRe = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{20,64}$`)

type telegramSettingsView struct {
	Configured bool   `json:"configured"`
	Bot        string `json:"bot"`
	PublicURL  string `json:"public_url"`
}

func (s *Server) telegramSettingsView() telegramSettingsView {
	return telegramSettingsView{
		Configured: s.telegram.currentToken() != "",
		Bot:        s.telegram.botName(),
		PublicURL:  s.publicURL(),
	}
}

// GET /api/settings/telegram (ActionSettings)
func (s *Server) getTelegramSettings(w http.ResponseWriter, r *http.Request, me store.User) {
	writeJSON(w, http.StatusOK, s.telegramSettingsView())
}

// PUT /api/settings/telegram (ActionSettings)
func (s *Server) saveTelegramSettings(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Token     *string `json:"token"`
		PublicURL *string `json:"public_url"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Token == nil && req.PublicURL == nil {
		writeError(w, http.StatusBadRequest, "token or public_url is required.")
		return
	}

	var cleanURL string
	if req.PublicURL != nil && strings.TrimSpace(*req.PublicURL) != "" {
		u, ok := cleanPublicURL(*req.PublicURL)
		if !ok {
			writeError(w, http.StatusBadRequest, "public_url must be an http:// or https:// base URL.")
			return
		}
		cleanURL = u
	}

	var botName string
	var tok string
	if req.Token != nil {
		tok = strings.TrimSpace(*req.Token)
		if !telegramBotTokenRe.MatchString(tok) {
			writeError(w, http.StatusBadRequest, "Invalid Telegram bot token format (expected 12345:ABC... from BotFather).")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		name, err := s.telegram.learnBot(ctx, tok)
		cancel()
		if err != nil {
			writeError(w, http.StatusBadRequest, "Telegram did not accept this token: "+err.Error())
			return
		}
		botName = name
	}

	if req.Token != nil {
		if err := s.telegram.setToken(tok, botName); err != nil {
			serverError(w, "save Telegram bot token", err)
			return
		}
		s.telegram.kick()
		s.record(r, me, "telegram.token.set", "telegram", store.ResultOK, "bot=@"+botName)
	}
	if req.PublicURL != nil {
		var err error
		if cleanURL == "" {
			_, err = s.db.Exec(`DELETE FROM settings WHERE key = ?`, settingsPublicURLKey)
		} else {
			err = store.SetSetting(s.db, settingsPublicURLKey, cleanURL)
		}
		if err != nil {
			serverError(w, "save public URL", err)
			return
		}
		s.record(r, me, "telegram.url.set", "telegram", store.ResultOK, cleanURL)
	}
	writeJSON(w, http.StatusOK, s.telegramSettingsView())
}

// DELETE /api/settings/telegram (ActionSettings)
func (s *Server) deleteTelegramSettings(w http.ResponseWriter, r *http.Request, me store.User) {
	if s.telegram.currentToken() == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.telegram.clearToken(); err != nil {
		serverError(w, "remove Telegram bot token", err)
		return
	}
	s.record(r, me, "telegram.token.clear", "telegram", store.ResultOK, "")
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/settings/telegram/test (ActionSettings)
func (s *Server) testTelegramSettings(w http.ResponseWriter, r *http.Request, me store.User) {
	token := s.telegram.currentToken()
	if token == "" {
		writeError(w, http.StatusConflict, "Configure a Telegram bot token first.")
		return
	}
	chatID, linked, err := store.LinkedTelegramChat(s.db, me.ID)
	if err != nil {
		serverError(w, "read linked Telegram chat", err)
		return
	}
	if !linked {
		writeError(w, http.StatusConflict, "Link your own Telegram account first (Profile -> Telegram): test alerts go to your chat.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := s.telegram.sendMessage(ctx, token, chatID, "infra-node: this is a test alert. IaC notifications will arrive here."); err != nil {
		writeError(w, http.StatusBadGateway, "Telegram refused the test message: "+err.Error())
		return
	}
	s.record(r, me, "telegram.test", me.Username, store.ResultOK, "")
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// GET /api/me/telegram (ActionSelf)
func (s *Server) getMyTelegram(w http.ResponseWriter, r *http.Request, me store.User) {
	_, linked, err := store.LinkedTelegramChat(s.db, me.ID)
	if err != nil {
		serverError(w, "read linked Telegram chat", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": s.telegram.currentToken() != "",
		"linked":    linked,
		"bot":       s.telegram.botName(),
	})
}

// POST /api/me/telegram/link (ActionSelf)
func (s *Server) linkMyTelegram(w http.ResponseWriter, r *http.Request, me store.User) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	bot, err := s.telegram.ensureBot(ctx)
	if err != nil {
		if s.telegram.currentToken() == "" {
			writeError(w, http.StatusConflict, "Telegram is not set up: ask an administrator to configure the bot token in Settings.")
			return
		}
		writeError(w, http.StatusBadGateway, "Could not reach Telegram: "+err.Error())
		return
	}
	code, expires, err := store.NewTelegramCode(s.db, me.ID, s.now())
	if err != nil {
		serverError(w, "generate Telegram link code", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url":        fmt.Sprintf("https://t.me/%s?start=%s", bot, code),
		"expires_at": expires.UTC(),
	})
}

// DELETE /api/me/telegram (ActionSelf)
func (s *Server) unlinkMyTelegram(w http.ResponseWriter, r *http.Request, me store.User) {
	removed, err := store.UnlinkTelegramChat(s.db, me.ID)
	if err != nil {
		serverError(w, "unlink Telegram account", err)
		return
	}
	if removed {
		s.record(r, me, "telegram.unlink", me.Username, store.ResultOK, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/drift/snooze (ActionOperate)
func (s *Server) snoozeDrift(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Kind      string `json:"kind"`       // "terraform" | "ansible"
		TargetKey string `json:"target_key"` // host name or machine name
		TargetID  int64  `json:"target_id"`
		Hours     int    `json:"hours"`
		Reason    string `json:"reason"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	targetKey := strings.TrimSpace(req.TargetKey)
	reason := strings.TrimSpace(req.Reason)
	if !store.ValidSnoozeKind(kind) {
		writeError(w, http.StatusBadRequest, "Snooze kind must be terraform or ansible.")
		return
	}
	if targetKey == "" {
		writeError(w, http.StatusBadRequest, "Target key is required.")
		return
	}
	if reason == "" || len(reason) > 300 {
		writeError(w, http.StatusBadRequest, "A snooze reason (1 to 300 characters) is required.")
		return
	}
	hours := req.Hours
	if hours <= 0 {
		hours = 24
	}
	if hours > 720 {
		writeError(w, http.StatusBadRequest, "Snooze duration cannot exceed 720 hours (30 days).")
		return
	}

	targetID := req.TargetID
	switch kind {
	case "ansible":
		if targetID == 0 {
			if hosts, err := store.ListHosts(s.db); err == nil {
				for _, h := range hosts {
					if h.Name == targetKey {
						targetID = h.ID
						break
					}
				}
			}
		}
		if targetID > 0 {
			if !s.requireHostScope(w, r, me, targetID, ActionOperate) {
				return
			}
		} else {
			sc, err := s.loadUserScope(me)
			if err != nil {
				serverError(w, "load access scope", err)
				return
			}
			if sc.scoped {
				writeError(w, http.StatusForbidden, "Your access is limited to assigned groups.")
				return
			}
		}
	case "terraform":
		m, err := store.GetMachineByName(s.db, targetKey)
		if err == nil {
			if !s.requireMachineScope(w, me, m, ActionOperate) {
				return
			}
			if targetID == 0 {
				targetID = m.TargetID
			}
		} else {
			sc, serr := s.loadUserScope(me)
			if serr != nil {
				serverError(w, "load access scope", serr)
				return
			}
			if sc.scoped {
				writeError(w, http.StatusForbidden, "Your access is limited to assigned groups.")
				return
			}
		}
	}

	now := s.now()
	expiresAt := now.Add(time.Duration(hours) * time.Hour)
	sn, err := store.UpsertDriftSnooze(s.db, store.DriftSnooze{
		Kind:      kind,
		TargetKey: targetKey,
		TargetID:  targetID,
		Reason:    reason,
		SnoozedBy: me.Username,
		CreatedAt: now.Unix(),
		ExpiresAt: expiresAt.Unix(),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.record(r, me, "drift.snooze", kind+" "+targetKey, store.ResultOK, fmt.Sprintf("%dh: %s", hours, reason))
	writeJSON(w, http.StatusOK, map[string]any{"snooze": sn})
}

// DELETE /api/drift/snooze (ActionOperate)
func (s *Server) unsnoozeDrift(w http.ResponseWriter, r *http.Request, me store.User) {
	if idStr := strings.TrimSpace(r.URL.Query().Get("id")); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "Invalid snooze ID.")
			return
		}
		sn, gerr := store.GetDriftSnooze(s.db, id)
		if gerr == nil {
			if !s.authorizeSnoozeAccess(w, r, me, sn.Kind, sn.TargetKey, sn.TargetID) {
				return
			}
		}
		removed, derr := store.DeleteDriftSnoozeByID(s.db, id)
		if derr != nil {
			serverError(w, "delete drift snooze", derr)
			return
		}
		if removed && gerr == nil {
			s.record(r, me, "drift.unsnooze", sn.Kind+" "+sn.TargetKey, store.ResultOK, "")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var req struct {
		Kind      string `json:"kind"`
		TargetKey string `json:"target_key"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !readJSON(w, r, &req) {
			return
		}
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	targetKey := strings.TrimSpace(req.TargetKey)
	if !store.ValidSnoozeKind(kind) || targetKey == "" {
		writeError(w, http.StatusBadRequest, "Snooze id or kind+target_key is required.")
		return
	}
	if !s.authorizeSnoozeAccess(w, r, me, kind, targetKey, 0) {
		return
	}
	removed, err := store.DeleteDriftSnoozeByTarget(s.db, kind, targetKey)
	if err != nil {
		serverError(w, "delete drift snooze", err)
		return
	}
	if removed {
		s.record(r, me, "drift.unsnooze", kind+" "+targetKey, store.ResultOK, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) authorizeSnoozeAccess(w http.ResponseWriter, r *http.Request, me store.User, kind, targetKey string, targetID int64) bool {
	if kind == "ansible" {
		if targetID == 0 {
			if hosts, err := store.ListHosts(s.db); err == nil {
				for _, h := range hosts {
					if h.Name == targetKey {
						targetID = h.ID
						break
					}
				}
			}
		}
		if targetID > 0 {
			return s.requireHostScope(w, r, me, targetID, ActionOperate)
		}
	}
	if kind == "terraform" {
		if m, err := store.GetMachineByName(s.db, targetKey); err == nil {
			return s.requireMachineScope(w, me, m, ActionOperate)
		}
	}
	sc, err := s.loadUserScope(me)
	if err != nil {
		serverError(w, "load access scope", err)
		return false
	}
	if sc.scoped {
		writeError(w, http.StatusForbidden, "Your access is limited to assigned groups.")
		return false
	}
	return true
}
