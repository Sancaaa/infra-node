package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStage18APITokensLifecycle(t *testing.T) {
	t.Parallel()
	db := openTestDB(t, filepath.Join(t.TempDir(), "tokens.db"))
	now := time.Unix(1790000000, 0)

	if _, err := CreateUser(db, "ci-admin", "VeryStrongPass!1", RoleAdmin); err != nil {
		t.Fatal(err)
	}

	// Rejects empty/invalid scopes and excessive TTL.
	if _, _, err := CreateAPIToken(db, "bad-scope", []string{"admin:all"}, "ci-admin", now.Add(24*time.Hour), now); !errors.Is(err, ErrBadTokenScope) {
		t.Fatalf("want ErrBadTokenScope, got %v", err)
	}
	if _, _, err := CreateAPIToken(db, "bad-ttl", []string{ScopeReadInventory}, "ci-admin", now.Add(-time.Hour), now); !errors.Is(err, ErrBadTokenExpiry) {
		t.Fatalf("want ErrBadTokenExpiry, got %v", err)
	}

	tok, plain, err := CreateAPIToken(db, "gh-actions", []string{ScopeTriggerGitSync, ScopeReadInventory}, "ci-admin", now.Add(30*24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 68 || tok.Prefix != plain[:12] {
		t.Fatalf("unexpected token format: len=%d prefix=%q", len(plain), tok.Prefix)
	}
	rawJSON, _ := json.Marshal(tok)
	if strings.Contains(string(rawJSON), "token_hash") || strings.Contains(string(rawJSON), plain) {
		t.Fatalf("APIToken JSON leaked secret fields: %s", string(rawJSON))
	}

	// Authenticate verifies SHA-256 hash, updates last_used_at, and resolves creator User.
	authTok, user, err := AuthenticateAPIToken(db, plain, now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("AuthenticateAPIToken: %v", err)
	}
	if authTok.ID != tok.ID || user.Username != "ci-admin" || !authTok.HasScope(ScopeTriggerGitSync) || authTok.HasScope(ScopeTriggerPlaybook) {
		t.Fatalf("unexpected auth result: tok=%+v user=%+v", authTok, user)
	}
	if authTok.LastUsedAt != now.Add(5*time.Minute).Unix() {
		t.Fatalf("expected last_used_at updated, got %d", authTok.LastUsedAt)
	}

	// Expired token is rejected cleanly.
	if _, _, err := AuthenticateAPIToken(db, plain, now.Add(31*24*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected expired token rejected with ErrNotFound, got %v", err)
	}

	// List omits raw token / digest.
	list, err := ListAPITokens(db)
	if err != nil || len(list) != 1 || list[0].Name != "gh-actions" {
		t.Fatalf("ListAPITokens = %+v, err=%v", list, err)
	}

	// Revocation blocks auth immediately.
	if err := RevokeAPIToken(db, tok.ID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AuthenticateAPIToken(db, plain, now.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected revoked token rejected with ErrNotFound, got %v", err)
	}

	if err := DeleteAPIToken(db, tok.ID); err != nil {
		t.Fatal(err)
	}
	list2, err := ListAPITokens(db)
	if err != nil || len(list2) != 0 {
		t.Fatalf("expected empty list after delete, got %+v, err=%v", list2, err)
	}
}
