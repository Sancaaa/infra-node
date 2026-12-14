package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"infra-node/internal/store"
)

const (
	telegramTokenRelPath = "secrets/telegram-token"
	maxTelegramText      = 4000
	settingsPublicURLKey = "public_url"
)

type telegramAlert struct {
	Key      string // optional deduplication key
	Severity string // "critical", "warn", "info"
	Resolved bool
	Title    string
	Detail   string
	LinkHash string // e.g. "#/hosts" or "#/"
	HostIDs  []int64
	GroupID  int64
	Machines []store.Machine
}

// telegramHub manages outbound-only Telegram Bot API polling (/start <code>)
// and buffered alert delivery filtered in real time by user status and scope.
type telegramHub struct {
	s           *Server
	api         string
	client      *http.Client
	pollSeconds int

	mu    sync.Mutex
	dir   string
	token string
	bot   string

	queue chan telegramAlert
	wake  chan struct{}
}

func newTelegramHub(s *Server, dataDir string) *telegramHub {
	t := &telegramHub{
		s:           s,
		api:         "https://api.telegram.org",
		client:      &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		pollSeconds: 30,
		dir:         dataDir,
		queue:       make(chan telegramAlert, 256),
		wake:        make(chan struct{}, 1),
	}
	if dataDir != "" {
		if raw, err := os.ReadFile(filepath.Join(dataDir, filepath.FromSlash(telegramTokenRelPath))); err == nil { // #nosec G304 -- fixed telegramTokenRelPath inside controlled dataDir
			t.token = strings.TrimSpace(string(raw))
		}
	}
	return t
}

func (t *telegramHub) currentToken() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.token
}

func (t *telegramHub) botName() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.bot
}

func (t *telegramHub) kick() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *telegramHub) setToken(token, bot string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dir == "" {
		return errors.New("the server has no data folder for the Telegram token")
	}
	path := filepath.Join(t.dir, filepath.FromSlash(telegramTokenRelPath))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create secrets folder: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	t.token, t.bot = token, bot
	return nil
}

func (t *telegramHub) clearToken() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dir != "" {
		path := filepath.Join(t.dir, filepath.FromSlash(telegramTokenRelPath))
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	t.token, t.bot = "", ""
	return nil
}

func withoutURLAddress(err error, token string) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if token != "" && strings.Contains(err.Error(), token) {
		return errors.New(strings.ReplaceAll(err.Error(), token, "[REDACTED]"))
	}
	return err
}

func (t *telegramHub) call(ctx context.Context, token, method string, params, result any) error {
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.api+"/bot"+token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("telegram %s: %w", method, withoutURLAddress(err, token))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram %s: %w", method, withoutURLAddress(err, token))
	}
	defer resp.Body.Close()

	var answer struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer); err != nil {
		return fmt.Errorf("telegram %s: unreadable response (HTTP %d)", method, resp.StatusCode)
	}
	if !answer.OK {
		desc := strings.ReplaceAll(answer.Description, token, "[REDACTED]")
		return fmt.Errorf("telegram %s: %s", method, desc)
	}
	if result != nil {
		if err := json.Unmarshal(answer.Result, result); err != nil {
			return fmt.Errorf("telegram %s: unreadable result", method)
		}
	}
	return nil
}

func (t *telegramHub) learnBot(ctx context.Context, token string) (string, error) {
	var me struct {
		Username string `json:"username"`
	}
	if err := t.call(ctx, token, "getMe", struct{}{}, &me); err != nil {
		return "", err
	}
	if me.Username == "" {
		return "", errors.New("telegram getMe: the bot has no username")
	}
	return me.Username, nil
}

func (t *telegramHub) ensureBot(ctx context.Context) (string, error) {
	token := t.currentToken()
	if token == "" {
		return "", errors.New("no bot token")
	}
	if name := t.botName(); name != "" {
		return name, nil
	}
	name, err := t.learnBot(ctx, token)
	if err != nil {
		return "", err
	}
	t.mu.Lock()
	if t.token == token {
		t.bot = name
	}
	t.mu.Unlock()
	return name, nil
}

func (t *telegramHub) sendMessage(ctx context.Context, token string, chatID int64, text string) error {
	if len(text) > maxTelegramText {
		text = text[:maxTelegramText]
	}
	// Always plain text with web page preview disabled (no parse_mode).
	return t.call(ctx, token, "sendMessage", map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}, nil)
}

type telegramUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
}

// RunTelegram long-polls Bot API getUpdates for /start <code> linking messages
// and drains the buffered outbound alert queue until ctx is canceled.
func (s *Server) RunTelegram(ctx context.Context) {
	t := s.telegram
	go t.sendLoop(ctx)

	var lastToken string
	var offset int64
	failures := 0
	for ctx.Err() == nil {
		token := t.currentToken()
		if token == "" {
			failures = 0
			t.sleep(ctx, time.Minute)
			continue
		}
		if token != lastToken {
			lastToken, offset = token, 0
		}
		if _, err := t.ensureBot(ctx); err != nil {
			failures++
			slog.Warn("telegram: cannot reach bot", "err", err)
			t.sleep(ctx, telegramRetryDelay(failures))
			continue
		}

		var updates []telegramUpdate
		err := t.call(ctx, token, "getUpdates", map[string]any{
			"offset":          offset,
			"timeout":         t.pollSeconds,
			"allowed_updates": []string{"message"},
		}, &updates)
		if err != nil {
			if ctx.Err() == nil {
				failures++
				slog.Warn("telegram: reading updates failed", "err", err)
				t.sleep(ctx, telegramRetryDelay(failures))
			}
			continue
		}
		failures = 0
		for _, u := range updates {
			offset = u.UpdateID + 1
			t.handleUpdate(ctx, token, u)
		}
	}
}

func telegramRetryDelay(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	d := 5 * time.Second << min(failures-1, 4)
	return min(d, time.Minute)
}

func (t *telegramHub) sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-t.wake:
	case <-timer.C:
	}
}

func (t *telegramHub) handleUpdate(ctx context.Context, token string, u telegramUpdate) {
	if u.Message == nil || u.Message.Chat.Type != "private" {
		return
	}
	command, code, _ := strings.Cut(strings.TrimSpace(u.Message.Text), " ")
	if command != "/start" && !strings.HasPrefix(command, "/start@") {
		return
	}
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 64 {
		return
	}
	uid, username, ok, err := store.ConsumeTelegramCode(t.s.db, code, u.Message.Chat.ID, t.s.now())
	if err != nil {
		slog.Error("telegram: consume link code", "err", err)
		return
	}
	if !ok {
		return
	}
	_ = store.AddEvent(t.s.db, store.Event{
		UserID: uid, Username: username, Action: "telegram.link", Result: store.ResultOK,
	})
	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	text := "This chat is now linked to " + username + " on infra-node. You will receive alerts for IaC drift, failed runs, and host connectivity within your authorized scope."
	if err := t.sendMessage(sendCtx, token, u.Message.Chat.ID, text); err != nil {
		slog.Warn("telegram: could not confirm link", "err", err)
	}
}

// notify enqueues an alert when a Telegram bot token is configured.
func (s *Server) notify(a telegramAlert) {
	if s.telegram == nil || s.telegram.currentToken() == "" {
		return
	}
	select {
	case s.telegram.queue <- a:
	default:
		slog.Warn("telegram: dispatch queue full, dropping alert", "title", a.Title)
	}
}

func (t *telegramHub) sendLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-t.queue:
			t.deliver(ctx, a)
		}
	}
}

func (t *telegramHub) deliver(ctx context.Context, a telegramAlert) {
	token := t.currentToken()
	if token == "" {
		return
	}
	chats, err := t.recipients(a)
	if err != nil {
		slog.Error("telegram: list recipients", "err", err)
		return
	}
	if len(chats) == 0 {
		return
	}
	text := t.formatAlert(a)
	for _, chatID := range chats {
		sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := t.sendMessage(sendCtx, token, chatID, text)
		cancel()
		if err != nil {
			slog.Warn("telegram: send alert failed", "err", err)
		}
	}
}

func (t *telegramHub) recipients(a telegramAlert) ([]int64, error) {
	linked, err := store.ListLinkedTelegramUsers(t.s.db)
	if err != nil {
		return nil, err
	}
	var chats []int64
	for _, lu := range linked {
		sc, err := t.s.loadUserScope(lu.User)
		if err != nil {
			return nil, err
		}
		if t.s.canViewTarget(sc, a) {
			chats = append(chats, lu.ChatID)
		}
	}
	return chats, nil
}

// canViewTarget evaluates Stage 13 scoped RBAC in real time at alert send time.
func (s *Server) canViewTarget(sc userScope, a telegramAlert) bool {
	if sc.admin || !sc.scoped {
		return true
	}
	if a.GroupID > 0 && sc.canGroup(a.GroupID, ActionView) {
		return true
	}
	for _, hid := range a.HostIDs {
		if sc.canHost(hid, ActionView) {
			return true
		}
	}
	for _, m := range a.Machines {
		if sc.canMachine(m, ActionView) {
			return true
		}
	}
	return false
}

func (t *telegramHub) formatAlert(a telegramAlert) string {
	var b strings.Builder
	if a.Resolved {
		b.WriteString("[RESOLVED] ")
	} else {
		sev := strings.ToUpper(strings.TrimSpace(a.Severity))
		if sev == "" {
			sev = "WARN"
		}
		b.WriteString("[" + sev + "] ")
	}
	b.WriteString(a.Title)
	if strings.TrimSpace(a.Detail) != "" {
		b.WriteString("\n" + strings.TrimSpace(a.Detail))
	}
	if base := t.s.publicURL(); base != "" {
		link := base
		if a.LinkHash != "" {
			link += "/" + strings.TrimLeft(a.LinkHash, "/")
		}
		b.WriteString("\n" + link)
	}
	text := b.String()
	if len(text) > maxTelegramText {
		text = text[:maxTelegramText]
	}
	return text
}

func (s *Server) publicURL() string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, settingsPublicURLKey).Scan(&v); err != nil {
		return ""
	}
	return v
}

func cleanPublicURL(raw string) (string, bool) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" || len(raw) > 2048 {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, " \t\r\n") {
		return "", false
	}
	return raw, true
}
