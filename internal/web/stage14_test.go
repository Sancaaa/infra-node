package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"infra-node/internal/store"
	"infra-node/internal/tf"
)

type fakeTelegramAPI struct {
	mu       sync.Mutex
	token    string
	bot      string
	sent     []sentTelegramMsg
	updates  []telegramUpdate
	getMeCnt int
}

type sentTelegramMsg struct {
	ChatID         int64  `json:"chat_id"`
	Text           string `json:"text"`
	DisablePreview bool   `json:"disable_web_page_preview"`
	ParseMode      string `json:"parse_mode"`
}

func startFakeTelegramServer(t *testing.T, token, bot string) (*fakeTelegramAPI, *httptest.Server) {
	t.Helper()
	ft := &fakeTelegramAPI{token: token, bot: bot}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := "/bot" + ft.token + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "description": "Unauthorized"})
			return
		}
		method := strings.TrimPrefix(r.URL.Path, prefix)
		switch method {
		case "getMe":
			ft.mu.Lock()
			ft.getMeCnt++
			ft.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":     true,
				"result": map[string]any{"username": ft.bot},
			})
		case "sendMessage":
			var msg sentTelegramMsg
			if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "description": "bad json"})
				return
			}
			ft.mu.Lock()
			ft.sent = append(ft.sent, msg)
			ft.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
		case "getUpdates":
			ft.mu.Lock()
			ups := ft.updates
			ft.updates = nil
			ft.mu.Unlock()
			if ups == nil {
				ups = []telegramUpdate{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": ups})
		default:
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "description": "unknown method"})
		}
	}))
	t.Cleanup(srv.Close)
	return ft, srv
}

func (ft *fakeTelegramAPI) messages() []sentTelegramMsg {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	out := make([]sentTelegramMsg, len(ft.sent))
	copy(out, ft.sent)
	return out
}

func TestStage14TelegramSettingsAndLinking(t *testing.T) {
	t.Parallel()
	const testToken = "987654321:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	ft, srv := startFakeTelegramServer(t, testToken, "infra_test_bot")

	a := newTestApp(t)
	a.s.telegram.api = srv.URL
	a.s.telegram.pollSeconds = 1

	_, admin := a.user("ada", store.RoleAdmin)
	_, opCookie := a.user("bob", store.RoleOperator)

	// Non-admin cannot access Telegram settings.
	want(t, a.do("GET", "/api/settings/telegram", opCookie, nil), http.StatusForbidden)
	want(t, a.do("PUT", "/api/settings/telegram", opCookie, map[string]any{"token": testToken}), http.StatusForbidden)

	// Invalid token / invalid URL rejected cleanly (400), token scrubbed on errors.
	want(t, a.do("PUT", "/api/settings/telegram", admin, map[string]any{"token": "not-a-token"}), http.StatusBadRequest)
	want(t, a.do("PUT", "/api/settings/telegram", admin, map[string]any{"public_url": "ftp://bad.example.com"}), http.StatusBadRequest)
	want(t, a.do("PUT", "/api/settings/telegram", admin, map[string]any{"token": "123456:WRONG_SECRET_TOKEN_1234567890"}), http.StatusBadRequest)

	// Test before token or link exists -> 409 Conflict.
	want(t, a.do("POST", "/api/settings/telegram/test", admin, nil), http.StatusConflict)

	// Save valid token + public URL.
	putRec := a.do("PUT", "/api/settings/telegram", admin, map[string]any{
		"token":      testToken,
		"public_url": "https://infra.example.com/",
	})
	want(t, putRec, http.StatusOK)
	if strings.Contains(putRec.Body.String(), testToken) {
		t.Fatalf("PUT response leaked bot token: %s", putRec.Body.String())
	}
	if !strings.Contains(putRec.Body.String(), `"bot":"infra_test_bot"`) || !strings.Contains(putRec.Body.String(), `"public_url":"https://infra.example.com"`) {
		t.Fatalf("unexpected telegram settings response: %s", putRec.Body.String())
	}

	// Token stored in secrets/telegram-token and registered in streamSecrets().
	tokFile := filepath.Join(a.dir, "secrets", "telegram-token")
	rawTok, err := os.ReadFile(tokFile)
	if err != nil || strings.TrimSpace(string(rawTok)) != testToken {
		t.Fatalf("telegram token file read = %q, err=%v", string(rawTok), err)
	}
	var foundInSecrets bool
	for _, sec := range a.s.streamSecrets() {
		if sec == testToken {
			foundInSecrets = true
		}
	}
	if !foundInSecrets {
		t.Fatal("streamSecrets missing telegram-token")
	}

	// Test message requires linked chat first (409).
	want(t, a.do("POST", "/api/settings/telegram/test", admin, nil), http.StatusConflict)

	// Generate link code via /api/me/telegram/link.
	linkRec := a.do("POST", "/api/me/telegram/link", admin, nil)
	want(t, linkRec, http.StatusOK)
	var linkOut struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(linkRec.Body.Bytes(), &linkOut)
	const linkPrefix = "https://t.me/infra_test_bot?start="
	if !strings.HasPrefix(linkOut.URL, linkPrefix) {
		t.Fatalf("unexpected link URL: %q", linkOut.URL)
	}
	code := strings.TrimPrefix(linkOut.URL, linkPrefix)

	// Queue updates in fake Telegram: non-private chat, stranger text, and valid /start <code>.
	ft.mu.Lock()
	ft.updates = []telegramUpdate{
		{UpdateID: 1, Message: &struct {
			Text string `json:"text"`
			Chat struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"chat"`
		}{Text: "/start " + code, Chat: struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		}{ID: -555, Type: "group"}}},
		{UpdateID: 2, Message: &struct {
			Text string `json:"text"`
			Chat struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"chat"`
		}{Text: "hello bot", Chat: struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		}{ID: 777, Type: "private"}}},
		{UpdateID: 3, Message: &struct {
			Text string `json:"text"`
			Chat struct {
				ID   int64  `json:"id"`
				Type string `json:"type"`
			} `json:"chat"`
		}{Text: "/start " + code, Chat: struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		}{ID: 888001, Type: "private"}}},
	}
	ft.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.s.RunTelegram(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(ft.messages()) >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	msgs := ft.messages()
	if len(msgs) != 1 || msgs[0].ChatID != 888001 || !strings.Contains(msgs[0].Text, "linked to ada") || !msgs[0].DisablePreview || msgs[0].ParseMode != "" {
		t.Fatalf("unexpected link confirmation messages: %+v", msgs)
	}

	meTg := a.do("GET", "/api/me/telegram", admin, nil)
	want(t, meTg, http.StatusOK)
	if !strings.Contains(meTg.Body.String(), `"linked":true`) {
		t.Fatalf("expected linked=true, got: %s", meTg.Body.String())
	}

	// Admin test alert now delivers cleanly.
	want(t, a.do("POST", "/api/settings/telegram/test", admin, nil), http.StatusOK)
	msgs = ft.messages()
	if len(msgs) != 2 || !strings.Contains(msgs[1].Text, "test alert") {
		t.Fatalf("expected test alert delivery, got: %+v", msgs)
	}

	// Unlink & delete token cleanly.
	want(t, a.do("DELETE", "/api/me/telegram", admin, nil), http.StatusNoContent)
	want(t, a.do("DELETE", "/api/settings/telegram", admin, nil), http.StatusNoContent)
	if _, err := os.Stat(tokFile); !os.IsNotExist(err) {
		t.Fatalf("expected telegram-token to be removed, err=%v", err)
	}
}

func TestStage14RBACFilteredAlertsAndRunFailures(t *testing.T) {
	t.Parallel()
	const testToken = "987654321:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	ft, srv := startFakeTelegramServer(t, testToken, "infra_rbac_bot")

	a := newTestApp(t)
	a.s.telegram.api = srv.URL
	a.s.telegram.pollSeconds = 1

	adaUser, admin := a.user("ada", store.RoleAdmin)
	want(t, a.do("PUT", "/api/settings/telegram", admin, map[string]any{
		"token":      testToken,
		"public_url": "https://infra.example.com",
	}), http.StatusOK)

	stgHost := addTestHostDB(t, a, "stg-app", 2301, "staging", "", "", "", 22)
	prdHost := addTestHostDB(t, a, "prd-db", 2302, "prod", "", "", "", 22)

	rG := a.do("POST", "/api/groups", admin, map[string]any{"name": "staging_grp", "environment": "staging"})
	want(t, rG, http.StatusCreated)
	stgGID := mustID(t, a.idOf(rG.Body))
	want(t, a.do("POST", "/api/groups/"+itoa(stgGID)+"/hosts", admin, map[string]any{"add": []int64{stgHost.ID}}), http.StatusNoContent)

	opUser, _ := a.user("scoped-op", store.RoleViewer)
	want(t, a.do("POST", "/api/users/"+itoa(opUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": stgGID, "role": store.RoleOperator}},
	}), http.StatusOK)
	disUser, _ := a.user("disabled-op", store.RoleOperator)
	want(t, a.do("POST", "/api/users/"+itoa(disUser.ID)+"/disable", admin, nil), http.StatusNoContent)

	now := time.Now()
	linkDirect := func(uid int64, chatID int64) {
		code, _, err := store.NewTelegramCode(a.db, uid, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`INSERT INTO telegram_links (user_id, chat_id, linked_at) VALUES (?, ?, ?)`, uid, chatID, now.Unix()); err != nil {
			// Ensure disabled user link can also be tested cleanly at deliver time.
			t.Fatal(err)
		}
		_ = code
	}
	linkDirect(adaUser.ID, 101)
	linkDirect(opUser.ID, 202)
	linkDirect(disUser.ID, 303)

	// 1. Out-of-scope critical alert for prd-db -> only admin (101) receives it; scoped-op (202) and disabled-op (303) do not.
	a.s.telegram.deliver(context.Background(), telegramAlert{
		Severity: "critical",
		Title:    "Run failed: prd-db",
		Detail:   "task failed",
		LinkHash: "#/audit",
		HostIDs:  []int64{prdHost.ID},
	})
	msgs := ft.messages()
	if len(msgs) != 1 || msgs[0].ChatID != 101 || !strings.Contains(msgs[0].Text, "https://infra.example.com/#/audit") {
		t.Fatalf("expected only admin chat 101 with deep-link, got: %+v", msgs)
	}

	// 2. In-scope alert for stg-app -> both admin (101) and scoped-op (202) receive it; disabled (303) does not.
	a.s.telegram.deliver(context.Background(), telegramAlert{
		Resolved: true,
		Title:    "Host online: stg-app",
		LinkHash: "#/hosts",
		HostIDs:  []int64{stgHost.ID},
	})
	msgs = ft.messages()
	if len(msgs) != 3 {
		t.Fatalf("expected 3 total messages (101 before; 101+202 now), got: %+v", msgs)
	}
	if !strings.Contains(msgs[1].Text, "[RESOLVED] Host online: stg-app") || msgs[2].ChatID != 202 {
		t.Fatalf("unexpected in-scope resolved delivery: %+v", msgs[1:])
	}
}

func TestStage14DriftAlertsAndSnooze(t *testing.T) {
	t.Parallel()
	const testToken = "987654321:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	ft, srv := startFakeTelegramServer(t, testToken, "infra_drift_bot")

	a := newTestApp(t)
	a.s.telegram.api = srv.URL
	adaUser, admin := a.user("ada", store.RoleAdmin)
	want(t, a.do("PUT", "/api/settings/telegram", admin, map[string]any{"token": testToken}), http.StatusOK)

	if _, err := a.db.Exec(`INSERT INTO telegram_links (user_id, chat_id, linked_at) VALUES (?, 501, ?)`, adaUser.ID, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}

	// Snooze validation + RBAC scope check.
	hStg := addTestHostDB(t, a, "stg-drift-host", 2310, "staging", "", "", "", 22)
	hPrd := addTestHostDB(t, a, "prd-drift-host", 2311, "prod", "", "", "", 22)
	rG := a.do("POST", "/api/groups", admin, map[string]any{"name": "stg_only", "environment": "staging"})
	want(t, rG, http.StatusCreated)
	stgGID := mustID(t, a.idOf(rG.Body))
	want(t, a.do("POST", "/api/groups/"+itoa(stgGID)+"/hosts", admin, map[string]any{"add": []int64{hStg.ID}}), http.StatusNoContent)

	opUser, scopedOp := a.user("scoped-snooze", store.RoleViewer)
	want(t, a.do("POST", "/api/users/"+itoa(opUser.ID)+"/group-roles", admin, map[string]any{
		"roles": []map[string]any{{"group_id": stgGID, "role": store.RoleOperator}},
	}), http.StatusOK)

	// Missing reason -> 400.
	want(t, a.do("POST", "/api/drift/snooze", scopedOp, map[string]any{
		"kind": "ansible", "target_key": "stg-drift-host", "hours": 24, "reason": "  ",
	}), http.StatusBadRequest)
	// Out of scope host -> 403.
	want(t, a.do("POST", "/api/drift/snooze", scopedOp, map[string]any{
		"kind": "ansible", "target_key": "prd-drift-host", "hours": 24, "reason": "defer",
	}), http.StatusForbidden)
	// In-scope host snooze -> 200.
	snRec := a.do("POST", "/api/drift/snooze", scopedOp, map[string]any{
		"kind": "ansible", "target_key": "stg-drift-host", "hours": 24, "reason": "Intentional hotfix on host",
	})
	want(t, snRec, http.StatusOK)

	// Overview shows active snooze with reason.
	ovRec := a.do("GET", "/api/overview", scopedOp, nil)
	want(t, ovRec, http.StatusOK)
	if !strings.Contains(ovRec.Body.String(), `"Intentional hotfix on host"`) {
		t.Fatalf("overview missing snooze reason: %s", ovRec.Body.String())
	}

	// Snoozed ansible drift triggers ZERO Telegram alert, whereas unsnoozed prd-drift-host alerts admin, and resolution sends [RESOLVED].
	a.s.handleAnsibleDriftAlerts([]store.Host{hStg, hPrd}, complianceReport{
		Drifted: []hostDrift{
			{HostID: hStg.ID, HostName: hStg.Name, Changes: []change{{Title: "nginx"}}},
			{HostID: hPrd.ID, HostName: hPrd.Name, Changes: []change{{Title: "base"}}},
		},
	})

	// Drain buffered queue synchronously via deliver or short sendLoop.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.s.telegram.sendLoop(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(ft.messages()) >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(15 * time.Millisecond) // allow any unexpected snoozed message time to surface
	msgs := ft.messages()
	if len(msgs) != 1 || !strings.Contains(msgs[0].Text, "prd-drift-host") || strings.Contains(msgs[0].Text, "stg-drift-host") {
		cancel()
		<-done
		t.Fatalf("expected only unsnoozed prd-drift-host alert, got: %+v", msgs)
	}

	// Resolve drift on prd-drift-host -> [RESOLVED] sent.
	a.s.handleAnsibleDriftAlerts([]store.Host{hPrd}, complianceReport{Drifted: []hostDrift{}})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(ft.messages()) >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	msgs = ft.messages()
	if len(msgs) != 2 || !strings.Contains(msgs[1].Text, "[RESOLVED] Ansible drift resolved: prd-drift-host") {
		t.Fatalf("expected resolved alert for prd-drift-host, got: %+v", msgs)
	}

	// Unsnooze cleans up cleanly (204).
	want(t, a.do("DELETE", "/api/drift/snooze", scopedOp, map[string]any{"kind": "ansible", "target_key": "stg-drift-host"}), http.StatusNoContent)
	ovAfter := a.do("GET", "/api/overview", scopedOp, nil)
	want(t, ovAfter, http.StatusOK)
	if strings.Contains(ovAfter.Body.String(), `"Intentional hotfix on host"`) {
		t.Fatalf("expected snooze to be deleted from overview: %s", ovAfter.Body.String())
	}

	// Terraform drift alert + snooze suppression + resolved transition.
	want(t, a.do("POST", "/api/drift/snooze", admin, map[string]any{
		"kind": "terraform", "target_key": "snoozed-ct", "target_id": 1, "hours": 24, "reason": "Scheduled resize",
	}), http.StatusOK)
	a.s.handleTerraformDriftAlerts(1, []tf.DriftDetail{
		{Machine: "snoozed-ct", Sentence: "disk changed"},
		{Machine: "live-ct", Sentence: "cores changed outside infra-node"},
	})
	a.s.handleTerraformDriftAlerts(1, nil)

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		a.s.telegram.sendLoop(ctx2)
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(ft.messages()) >= 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(15 * time.Millisecond)
	cancel2()
	<-done2
	msgs = ft.messages()
	if len(msgs) != 4 || !strings.Contains(msgs[2].Text, "Terraform drift detected: live-ct") || !strings.Contains(msgs[3].Text, "[RESOLVED] Terraform drift resolved: live-ct") {
		t.Fatalf("unexpected terraform drift/resolve messages: %+v", msgs)
	}
}
